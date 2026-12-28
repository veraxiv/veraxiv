import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import pg from '../node_modules/pg/lib/index.js';
import { PostgresOperationalStore } from '../dist/operational-postgres-store.js';
import { OperationalConsoleService } from '../dist/operations.js';
import { createControlServer } from '../dist/server.js';

const runtimeUrl = process.env.T24_DATABASE_URL;
const inspectionUrl = process.env.T24_INSPECTION_DATABASE_URL;
if (!runtimeUrl || !inspectionUrl) throw new Error('T24_POSTGRES_CONFIGURATION_REQUIRED');
const pool = new pg.Pool({ connectionString: runtimeUrl, max: 2 });
const inspectionPool = new pg.Pool({ connectionString: inspectionUrl, max: 2 });
const store = new PostgresOperationalStore(pool);
const service = new OperationalConsoleService(store, () => '2026-10-08T00:04:00.000Z');
const responder = { tenantId: 'tenant-a', principalId: 'responder-a', roles: new Set(['incident_responder', 'console_reader']) };
const otherTenant = { tenantId: 'tenant-b', principalId: 'responder-b', roles: new Set(['incident_responder', 'console_reader']) };
const app = createControlServer({}, { authenticate: async (request) => request.headers.authorization === 'Bearer tenant-b' ? otherTenant : responder }, service);

test('PostgreSQL export is tenant-RLS scoped and appends immutable actor/digest audit', async (t) => {
  app.listen(0, '127.0.0.1');
  await once(app, 'listening');
  t.after(async () => { await new Promise((resolve) => app.close(resolve)); await Promise.all([pool.end(), inspectionPool.end()]); });
  const url = `http://127.0.0.1:${app.address().port}/v1/incidents/inc-11111111-1111-4111-8111-111111111111/export`;
  const accepted = await fetch(url);
  const responseText = await accepted.text();
  assert.equal(accepted.status, 200, responseText);
  const manifest = JSON.parse(responseText);
  assert.equal(manifest.tenant_id, 'tenant-a');
  assert.equal(manifest.completeness, 'INCOMPLETE', 'missing receipt proof must not be promoted to a complete export');
  assert.doesNotMatch(JSON.stringify(manifest), /SECRET-CANARY/);
  const audit = await inspectionPool.query(
    "SELECT actor_principal_id,incident_version,manifest_digest FROM vrx_control.incident_export_audit WHERE tenant_id='tenant-a'",
  );
  assert.deepEqual(audit.rows, [{ actor_principal_id: 'responder-a', incident_version: '2', manifest_digest: manifest.manifest_digest }]);
  const crossTenant = await fetch(url, { headers: { authorization: 'Bearer tenant-b' } });
  assert.equal(crossTenant.status, 404);
  const deniedAudit = await inspectionPool.query("SELECT count(*)::int AS count FROM vrx_control.incident_export_audit WHERE tenant_id='tenant-a'");
  assert.equal(deniedAudit.rows[0].count, 1, 'cross-tenant request must not create an export audit record');
  const invalidSelector = await fetch(`${url}?tenant_id=tenant-b`);
  assert.equal(invalidSelector.status, 400);

  const metricsUrl = `http://127.0.0.1:${app.address().port}/v1/observability/summary`;
  const metricsResponse = await fetch(metricsUrl);
  assert.equal(metricsResponse.status, 200);
  const metrics = await metricsResponse.json();
  assert.equal(metrics.actionCount, 1201, 'aggregation must include every action, not the console list limit of 100');
  assert.equal(Object.values(metrics.decisions).reduce((sum, value) => sum + value, 0), 1201);
  assert.equal(Object.values(metrics.executions).reduce((sum, value) => sum + value, 0), 1201);
  assert.equal(Object.keys(metrics.decisions).length, 6);
  assert.equal(Object.keys(metrics.riskTiers).length, 5);
  assert.doesNotMatch(JSON.stringify(metrics), /metric-action-|metric-principal-|PRIVATE_REASON_/);
  const tenantBMetrics = await fetch(metricsUrl, { headers: { authorization: 'Bearer tenant-b' } });
  assert.equal((await tenantBMetrics.json()).actionCount, 0);
  assert.equal((await fetch(`${metricsUrl}?tenant_id=tenant-b`)).status, 400);
});

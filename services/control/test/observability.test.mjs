import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { InMemoryOperationalStore, OperationalConsoleService } from '../dist/operations.js';
import { createControlServer } from '../dist/server.js';

const tenantA = { tenantId: 'tenant-a', principalId: 'reader-a', roles: new Set(['console_reader']) };
const tenantB = { tenantId: 'tenant-b', principalId: 'reader-b', roles: new Set(['console_reader']) };

function snapshot(tenantId, index) {
  const decisions = ['ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED'];
  const executions = ['NOT_STARTED', 'CLAIMED', 'EXECUTING', 'EXECUTED', 'EXECUTION_FAILED', 'OUTCOME_UNKNOWN'];
  const reconciliations = ['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE'];
  return {
    tenantId, actionId: `private-action-${index}`, version: 1, principalId: `private-principal-${index}`,
    actionDigest: `sha256:${String(index).padStart(64, '0')}`, riskTier: `R${index % 5}`,
    decision: decisions[index % decisions.length], reasonCodes: [`PRIVATE_REASON_${index}`],
    execution: executions[index % executions.length], reconciliation: reconciliations[index % reconciliations.length],
    assurance: 'local', receiptStatus: 'NOT_ISSUED', logStatus: 'NOT_COMMITTED', observedAt: '2026-10-08T00:00:00.000Z',
  };
}

test('operational metrics keep labels bounded and omit action, principal, and reason identifiers', async () => {
  const store = new InMemoryOperationalStore();
  const service = new OperationalConsoleService(store, () => '2026-10-08T01:00:00.000Z');
  for (let index = 0; index < 1200; index += 1) await store.appendAction(snapshot('tenant-a', index));
  for (let index = 0; index < 4; index += 1) await store.appendAction(snapshot('tenant-b', index));

  const result = await service.observability(tenantA);
  assert.equal(result.actionCount, 1200);
  assert.equal(result.incidentCount, 0);
  assert.deepEqual(Object.keys(result.decisions), ['EVALUATING', 'ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']);
  assert.equal(result.decisions.EVALUATING, 0, 'these fixtures contain only completed decisions; the bounded pending label stays zero');
  assert.equal(Object.values(result.decisions).reduce((sum, value) => sum + value, 0), 1200);
  assert.equal(Object.values(result.executions).reduce((sum, value) => sum + value, 0), 1200);
  assert.equal(Object.values(result.reconciliations).reduce((sum, value) => sum + value, 0), 1200);
  assert.equal(Object.values(result.riskTiers).reduce((sum, value) => sum + value, 0), 1200);
  assert.equal(JSON.stringify(result).includes('private-action-'), false);
  assert.equal(JSON.stringify(result).includes('private-principal-'), false);
  assert.equal(JSON.stringify(result).includes('PRIVATE_REASON_'), false);
  assert.equal(result.window, 'CURRENT_LATEST_STATE');
});

test('observability aggregates are server-tenant-scoped and restricted to console readers', async () => {
  const store = new InMemoryOperationalStore();
  await store.appendAction(snapshot('tenant-a', 1));
  await store.appendAction(snapshot('tenant-b', 2));
  const service = new OperationalConsoleService(store);
  assert.equal((await service.observability(tenantA)).actionCount, 1);
  await assert.rejects(service.observability({ ...tenantA, roles: new Set(['incident_responder']) }), /FORBIDDEN/);
});

test('HTTP summary route rejects selectors and returns only tenant-authorized aggregates', async (t) => {
  const store = new InMemoryOperationalStore();
  await store.appendAction(snapshot('tenant-a', 1));
  await store.appendAction(snapshot('tenant-b', 2));
  const service = new OperationalConsoleService(store);
  const server = createControlServer({}, { authenticate: async (request) => request.headers.authorization === 'Bearer tenant-b' ? tenantB : tenantA }, service);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}/v1/observability/summary`;
  const response = await fetch(base);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).actionCount, 1);
  assert.equal((await fetch(`${base}?tenant_id=tenant-b`)).status, 400);
  const tenantBResponse = await fetch(base, { headers: { authorization: 'Bearer tenant-b' } });
  assert.equal((await tenantBResponse.json()).actionCount, 1);
});

test('unrecognized or malformed aggregate labels fail closed instead of becoming metric dimensions', async () => {
  const store = { operationalMetricRows: async () => [{ dimension: 'decision', value: 'caller-controlled-label', count: 1 }] };
  const service = new OperationalConsoleService(store);
  await assert.rejects(service.observability(tenantA), /METRICS_SOURCE_INVALID/);
});

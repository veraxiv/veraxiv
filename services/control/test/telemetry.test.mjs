import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { ControlTelemetry, beginControlTelemetry, controlTelemetryFromEnvironment } from '../dist/telemetry.js';
import { InMemoryOperationalStore, OperationalConsoleService } from '../dist/operations.js';
import { InMemoryPolicyStore, PolicyLifecycle } from '../dist/policy-lifecycle.js';
import { createControlServer } from '../dist/server.js';

test('control HTTP spans, logs and metrics use bounded routes and exclude tenant from metric dimensions', async () => {
  const exported = [];
  const telemetry = new ControlTelemetry(new URL('http://127.0.0.1:4318/'), async (url, init) => {
    exported.push({ url: String(url), body: JSON.parse(init.body) });
    return new Response(null, { status: 200 });
  });
  const record = beginControlTelemetry({ method: 'POST', url: '/v1/actions?tenant_id=attacker' }, telemetry);
  record(503, 'tenant-a');
  const recordAgain = beginControlTelemetry({ method: 'POST', url: '/v1/actions' }, telemetry);
  recordAgain(503, 'tenant-a');
  await telemetry.flush();
  assert.deepEqual(exported.map((item) => new URL(item.url).pathname).sort(), ['/v1/logs', '/v1/metrics', '/v1/traces']);
  const traces = exported.find((item) => item.url.endsWith('/v1/traces')).body.resourceSpans[0].scopeSpans[0].spans;
  assert.equal(traces[0].name, 'action.propose');
  assert.ok(traces[0].attributes.some((attribute) => attribute.key === 'tenant.id' && attribute.value.stringValue === 'tenant-a'));
  const logs = exported.find((item) => item.url.endsWith('/v1/logs')).body.resourceLogs[0].scopeLogs[0].logRecords;
  assert.equal(logs[0].traceId, traces[0].traceId);
  assert.equal(logs[0].spanId, traces[0].spanId);
  const metrics = exported.find((item) => item.url.endsWith('/v1/metrics')).body.resourceMetrics[0].scopeMetrics[0].metrics;
  const serializedMetrics = JSON.stringify(metrics);
  assert.equal(serializedMetrics.includes('tenant-a'), false);
  const failedClose = metrics.find((metric) => metric.name === 'veraxiv.control.failed_close').sum.dataPoints;
  assert.equal(failedClose.length, 1);
  assert.equal(failedClose[0].asInt, '2');
  assert.equal(telemetry.droppedRecords(), 0);
});

test('OTLP exporter requires HTTPS outside loopback and reports failed export without throwing', async () => {
  assert.throws(() => new ControlTelemetry(new URL('http://collector.example.test')), /OTEL_ENDPOINT_HTTPS_REQUIRED/);
  const telemetry = new ControlTelemetry(new URL('http://127.0.0.1:4318/'), async () => new Response(null, { status: 503 }));
  const record = beginControlTelemetry({ method: 'GET', url: '/private/path/action-123?secret=canary' }, telemetry);
  record(404, 'tenant-a');
  await telemetry.flush();
  assert.equal(telemetry.droppedRecords(), 3);
});

test('invalid tenant and unexpected record fields do not reach exports', async () => {
  const exported = [];
  const telemetry = new ControlTelemetry(new URL('http://127.0.0.1:4318/'), async (_url, init) => {
    exported.push(init.body);
    return new Response(null, { status: 200 });
  });
  telemetry.record({event:'action.propose',requestId:'request-1',traceId:'a'.repeat(32),spanId:'b'.repeat(16),
    tenantId:'invalid tenant private-canary',status:200,durationMs:1,startedAtNs:'1000000',endedAtNs:'2000000',
    privateField:'unexpected-private-canary'});
  await telemetry.flush();
  assert.equal(exported.length, 3);
  assert.equal(JSON.stringify(exported).includes('private-canary'), false);
  assert.equal(JSON.stringify(exported).includes('tenant.id'), false);
});

test('control server emits tenant-bound request telemetry without request body or selector data', async (t) => {
  const records = [];
  const telemetry = { record: (value) => records.push(value) };
  const operations = new OperationalConsoleService(new InMemoryOperationalStore());
  const lifecycle = new PolicyLifecycle(new InMemoryPolicyStore(), { compileAndTest: async () => ({ passed: true, digest: 'sha256:ok', findings: [] }), evaluate: async () => 'DENY' });
  const server = createControlServer(lifecycle, { authenticate: async () => ({ tenantId: 'tenant-a', principalId: 'reader-a', roles: new Set(['console_reader']) }) }, operations, undefined, undefined, undefined, undefined, undefined, undefined, telemetry);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const response = await fetch(`http://127.0.0.1:${server.address().port}/v1/actions?private=canary`, { headers: { authorization: 'fixture' } });
  assert.equal(response.status, 200);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(records.length, 1);
  assert.equal(records[0].event, 'action.state.read');
  assert.equal(records[0].tenantId, 'tenant-a');
  assert.equal(records[0].status, 200);
  assert.equal(JSON.stringify(records[0]).includes('canary'), false);
});

test('environment configuration is opt-in and validates the OTLP endpoint', () => {
  assert.equal(controlTelemetryFromEnvironment({}), undefined);
  assert.throws(() => controlTelemetryFromEnvironment({ VERAXIV_OTEL_EXPORTER_OTLP_ENDPOINT: 'not a URL' }), /OTEL_ENDPOINT_INVALID/);
  assert.ok(controlTelemetryFromEnvironment({ VERAXIV_OTEL_EXPORTER_OTLP_ENDPOINT: 'http://localhost:4318' }));
});

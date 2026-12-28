const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { ApiError, ProtocolError, VeraxivClient } = require('../dist/sdk-typescript/src/index.js');

function response(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}
const state = JSON.parse(readFileSync(resolve(__dirname, '../../../tests/product/S12/fixtures/action-state-proposed.json'), 'utf8'));

test('validates successful state responses through the generated strict decoder', async () => {
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'secret', fetch: async () => response(200, state) });
  assert.equal((await client.actions.get('action-1')).authorization, 'EVALUATING');
});

test('waits for a human approval disposition without treating approval as authorization', async () => {
  let calls = 0;
  const client = new VeraxivClient({
    endpoint: 'https://api.example.test',
    credential: () => 'workload-secret',
    sleep: async () => {},
    fetch: async () => {
      calls++;
      const pending = { ...state, authorization: 'REQUIRE_APPROVAL', approval_status: 'WAITING_APPROVAL' };
      const approved = { ...pending, approval_status: 'APPROVED' };
      return response(200, calls === 1 ? pending : approved);
    },
  });
  const result = await client.actions.waitForApproval('action-1', { deadlineMs: Date.now() + 5_000 });
  assert.equal(calls, 2);
  assert.equal(result.approval_status, 'APPROVED');
  assert.equal(result.authorization, 'REQUIRE_APPROVAL');
});

test('approval observation deadline does not imply approval or action cancellation', async () => {
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'secret', fetch: async () => response(200, { ...state, authorization: 'REQUIRE_APPROVAL', approval_status: 'WAITING_APPROVAL' }) });
  await assert.rejects(client.actions.waitForApproval('action-1', { deadlineMs: Date.now() + 100 }), (error) => error.code === 'DEADLINE_EXCEEDED');
});

test('submits human approval with a separate credential and strict approval request contract', async () => {
  let authorization;
  let requestBody;
  let workloadCredentialReads = 0;
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => { workloadCredentialReads++; return 'workload-secret'; }, fetch: async (_url, init) => {
    authorization = new Headers(init.headers).get('authorization');
    requestBody = JSON.parse(String(init.body));
    return response(200, { schema_version: '1.0', operation_id: 'approval-1', action_id: 'action-1', state });
  } });
  const result = await client.actions.approve('action-1', 'APPROVED', 'approval-idem-1', 'human-step-up-token');
  assert.equal(result.action_id, 'action-1');
  assert.equal(authorization, 'Bearer human-step-up-token');
  assert.deepEqual(requestBody, { schema_version: '1.0', disposition: 'APPROVED', idempotency_key: 'approval-idem-1' });
  assert.equal(workloadCredentialReads, 0);
});

test('rejects empty human approval credentials before network access', async () => {
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'workload-secret', fetch: async () => { throw new Error('must not be called'); } });
  await assert.rejects(client.actions.approve('action-1', 'DENIED', 'approval-idem-2', '  '), /dedicated human credential/);
});

test('reads events with bounded pagination and validates the generated response contract', async () => {
  let requestUrl;
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'secret', fetch: async (url) => {
    requestUrl = new URL(url).toString();
    return response(200, { schema_version: '1.0', events: [{ schema_version: '1.0', tenant_id: 'tenant-a', event_id: 'event:2', action_id: 'action-1', action_version: 2, event_type: 'action.proposed', occurred_at: '2026-10-08T00:00:00.000Z', refs: [] }], next_cursor: 'event:3' });
  } });
  const page = await client.actions.getEvents('action-1', { cursor: 'event:2', limit: 25 });
  assert.equal(new URL(requestUrl).pathname, '/v1/actions/action-1/events');
  assert.equal(new URL(requestUrl).searchParams.get('cursor'), 'event:2');
  assert.equal(new URL(requestUrl).searchParams.get('limit'), '25');
  assert.equal(page.events[0].event_id, 'event:2');
  assert.equal(page.next_cursor, 'event:3');
  await assert.rejects(client.actions.getEvents('action-1', { limit: 101 }), /limit must be between 1 and 100/);
});

test('rejects additional response properties without returning raw server payload', async () => {
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'secret', fetch: async () => response(200, { ...state, allowed: true }) });
  await assert.rejects(client.actions.get('action-1'), (error) => error instanceof ProtocolError && error.code === 'RESPONSE_SCHEMA_INVALID' && !error.message.includes('allowed'));
});

test('keeps credentials out of API errors', async () => {
  let authorization = '';
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'top-secret', fetch: async (_url, init) => {
    authorization = new Headers(init.headers).get('authorization') || '';
    return response(403, { error: { code: 'FORBIDDEN', message: 'not allowed', request_id: 'req-1', retryable: false } });
  } });
  await assert.rejects(client.actions.get('action-1'), (error) => error instanceof ApiError && error.requestId === 'req-1' && !error.message.includes('top-secret'));
  assert.equal(authorization, 'Bearer top-secret');
});

test('uses stored action ID plus idempotency key and never auto-replays a mutation', async () => {
  let calls = 0;
  let body = '';
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'secret', maxReadAttempts: 4, fetch: async (_url, init) => {
    calls++;
    body = String(init.body || '');
    throw new Error('socket dropped after dispatch');
  } });
  await assert.rejects(client.actions.executeManaged('action-1', 'execute-1'));
  assert.equal(calls, 1);
  assert.deepEqual(JSON.parse(body), { schema_version: '1.0', idempotency_key: 'execute-1' });
});

test('retries bounded read 503 honoring Retry-After', async () => {
  let calls = 0;
  const sleeps = [];
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'secret', sleep: async (ms) => { sleeps.push(ms); }, fetch: async () => {
    calls++;
    return calls === 1 ? response(503, { error: { code: 'UNAVAILABLE', message: 'retry', request_id: 'req-503', retryable: true } }, { 'retry-after': '0.2' }) : response(200, state);
  } });
  assert.equal((await client.actions.get('action-1')).action_id, 'action-1');
  assert.equal(calls, 2);
  assert.deepEqual(sleeps, [200]);
});

test('external execution is always SDK_GATED and wait deadlines do not claim cancellation', async () => {
  let request;
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => 'secret', fetch: async (_url, init) => {
    request = JSON.parse(String(init.body));
    return response(201, { schema_version: '1.0', action_id: 'action-1', operation_id: 'operation-1', state });
  } });
  await client.actions.recordExecution('action-1', { idempotency_key: 'external-1', result: 'UNKNOWN', evidence_refs: [] });
  assert.equal(request.assurance, 'SDK_GATED');
  await assert.rejects(client.waitForOutcome('action-1', { deadlineMs: Date.now() - 1 }), /deadlineMs/);
});

test('rejects unsafe endpoints and empty credentials before network access', async () => {
  assert.throws(() => new VeraxivClient({ endpoint: 'http://example.com', credential: () => 'token' }), /HTTPS/);
  const client = new VeraxivClient({ endpoint: 'https://api.example.test', credential: () => '   ', fetch: async () => { throw new Error('must not be called'); } });
  await assert.rejects(client.actions.get('action-1'), /invalid credential/);
});

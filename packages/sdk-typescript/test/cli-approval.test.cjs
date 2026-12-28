const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createServer } = require('node:http');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { test } = require('node:test');

const state = JSON.parse(readFileSync(resolve(__dirname, '../../../tests/product/S12/fixtures/action-state-proposed.json'), 'utf8'));

test('CLI approval uses only VERAXIV_HUMAN_TOKEN and emits a non-authorizing action projection', async () => {
  let received;
  const server = createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      received = { method: request.method, url: request.url, authorization: request.headers.authorization,
        body: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ schema_version: '1.0', operation_id: 'approval-1', action_id: 'action-1', state }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  try {
    const cli = spawn(process.execPath, [resolve(__dirname, '../bin/veraxiv.cjs'), 'action', 'approve', 'action-1', 'approve', 'approval-idem-1'], {
      env: { ...process.env, VERAXIV_URL: `http://127.0.0.1:${address.port}`, VERAXIV_HUMAN_TOKEN: 'dedicated-human-step-up-token', VERAXIV_TOKEN: 'workload-only-token' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    cli.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
    cli.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
    const exitCode = await new Promise((resolve, reject) => {
      cli.once('error', reject);
      cli.once('exit', resolve);
    });
    assert.equal(exitCode, 0, stderr);
    assert.deepEqual(received, {
      method: 'POST', url: '/v1/actions/action-1/approvals', authorization: 'Bearer dedicated-human-step-up-token',
      body: { schema_version: '1.0', disposition: 'APPROVED', idempotency_key: 'approval-idem-1' },
    });
    assert.deepEqual(JSON.parse(stdout), { action_id: 'action-1', operation_id: 'approval-1', authorization: state.authorization, approval_status: state.approval_status });
    assert.equal(stdout.includes('dedicated-human-step-up-token'), false);
    assert.equal(stdout.includes('workload-only-token'), false);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

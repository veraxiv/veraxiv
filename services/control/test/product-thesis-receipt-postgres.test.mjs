// S55/J: an owned mutable database projection cannot alter independently pinned proof.
// Fresh signed fixtures exercise verification, not real managed adapter execution.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setup, cleanup, admin, folder } from './support/owned-receipt-log.mjs';

const require = createRequire(import.meta.url);
const fixture = require('../../../tests/fixtures/billing-usage-signed-receipt.cjs');
let original;
test.before(async () => {
  await setup();
  original = fixture('tenant-thesis', 'agent-thesis');
  await admin.query('CREATE TABLE thesis_receipt_projection (id text PRIMARY KEY, bundle jsonb NOT NULL)');
  writeFileSync(join(folder, 'independent-trust.json'), JSON.stringify(original.trust), { mode: 0o600 });
});
test.after(cleanup);
process.once('SIGINT', () => { void cleanup().finally(() => process.exit(130)); });
process.once('SIGTERM', () => { void cleanup().finally(() => process.exit(143)); });

function verify(bundle) {
  const file = join(folder, 'disclosed-bundle.json');
  writeFileSync(file, typeof bundle === 'string' ? bundle : JSON.stringify(bundle), { mode: 0o600 });
  const result = spawnSync(resolve('enforcement/receipt-verifier/target/debug/veraxiv-receipt-verify'),
    [join(folder, 'independent-trust.json'), file], { encoding: 'utf8', timeout: 15000 });
  assert.ifError(result.error);
  assert.equal(result.signal, null, 'actual verifier must finish within its bound');
  return { exit: result.status, result: result.stdout ? JSON.parse(result.stdout) : undefined };
}

async function disclose(id, change) {
  await admin.query('INSERT INTO thesis_receipt_projection VALUES ($1,$2)', [id, original.bundle]);
  if (change) {
    const altered = structuredClone(original.bundle);
    change(altered);
    // Deliberately bypass application write guards as a compromised database owner.
    // Only this owned disposable projection is mutated; trust and archive stay outside it.
    await admin.query('UPDATE thesis_receipt_projection SET bundle=$2 WHERE id=$1', [id, altered]);
  }
  return (await admin.query('SELECT bundle FROM thesis_receipt_projection WHERE id=$1', [id])).rows[0].bundle;
}

test('J: unchanged stored proof verifies under separately pinned receipt policy and checkpoint roots', async () => {
  const { exit, result } = verify(await disclose('original'));
  assert.equal(exit, 0);
  assert.equal(result.status, 'VERIFIED_UNDER_POLICY');
  for (const name of ['signature', 'action_digest', 'policy_digest', 'evidence_root', 'transparency']) {
    assert.equal(result.checks[name], 'PASS');
  }
  assert.equal(result.diagnostic_codes.includes('DECISION-DISCLOSURE-MISSING'), false);
  // These signatures are fixture-produced, not evidence of real managed adapter execution.
});

test('J: database action substitution fails even while original receipt signature remains valid', async () => {
  const { exit, result } = verify(await disclose('action', b => { b.action.parameters.content_digest = 'sha256:' + 'f'.repeat(64); }));
  assert.equal(exit, 1);
  assert.equal(result.status, 'INVALID');
  assert.equal(result.checks.signature, 'PASS');
  assert.equal(result.checks.action_digest, 'FAIL');
});

test('J: database changes to observed post-state invalidate signature and transparency binding', async () => {
  const { exit, result } = verify(await disclose('observed', b => { b.receipt.payload.post_state.digest = 'sha256:' + 'f'.repeat(64); }));
  assert.equal(exit, 1);
  assert.equal(result.checks.signature, 'FAIL');
  assert.equal(result.checks.transparency, 'FAIL');
});

test('J: replacing disclosed policy cannot preserve signed policy digest', async () => {
  const { exit, result } = verify(await disclose('policy', b => { b.policy.payload.budgets.max_attempts = 2; }));
  assert.equal(exit, 1);
  assert.equal(result.checks.signature, 'PASS');
  assert.equal(result.checks.policy_digest, 'FAIL');
});

test('J: database checkpoint replacement fails independent checkpoint verification', async () => {
  const { exit, result } = verify(await disclose('checkpoint', b => { b.checkpoint.payload.root_hash = 'sha256:' + 'f'.repeat(64); }));
  assert.equal(exit, 1);
  assert.equal(result.checks.transparency, 'FAIL');
});

test('J: deleting action disclosure yields incomplete rather than verified proof', async () => {
  const { exit, result } = verify(await disclose('missing', b => { delete b.action; }));
  assert.equal(exit, 2);
  assert.equal(result.status, 'INCOMPLETE');
  assert.equal(result.checks.action_digest, 'UNAVAILABLE');
});

test('J: cross-tenant receipt substitution is refused by independent configured tenant', async () => {
  const { exit } = verify(await disclose('tenant', b => { b.receipt.payload.tenant_id = 'tenant-other'; }));
  assert.equal(exit, 1);
});

test('J: a substituted policy decision cannot preserve the signed receipt binding', async () => {
  const { exit, result } = verify(await disclose('decision', b => { b.decision.payload.outcome = 'DENY'; }));
  assert.equal(exit, 1);
  assert.equal(result.checks.signature, 'FAIL');
  assert.ok(result.diagnostic_codes.includes('DECISION-SIGNATURE-OR-BINDING-INVALID'));
});

test('J: deleting decision disclosure remains incomplete even when receipt and checkpoint verify', async () => {
  const { exit, result } = verify(await disclose('missing-decision', b => { delete b.decision; }));
  assert.equal(exit, 2);
  assert.equal(result.status, 'INCOMPLETE');
  assert.equal(result.checks.transparency, 'PASS');
  assert.ok(result.diagnostic_codes.includes('DECISION-DISCLOSURE-MISSING'));
});

test('J: ambiguous duplicate JSON cannot hide a substituted receipt behind a valid one', async () => {
  const b = await disclose('ambiguous');
  const raw = JSON.stringify(b).replace('{', '{"receipt":{},');
  assert.equal(verify(raw).exit, 1);
});

test('J: original archive still verifies after database mutation without asserting present target safety', async () => {
  const altered = await disclose('archive', b => { b.action.resource.environment = 'production'; });
  assert.equal(verify(altered).exit, 1);
  assert.equal(verify(original.bundle).exit, 0);
  const stored = (await admin.query('SELECT bundle FROM thesis_receipt_projection WHERE id=$1', ['archive'])).rows[0].bundle;
  assert.equal(stored.action.resource.environment, 'production', 'verifier must not rewrite compromised projection');
  assert.equal(original.bundle.action.resource.environment, 'sandbox');
});

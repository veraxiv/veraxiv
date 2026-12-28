// Actual checked native Unix client; controlled reply is protocol evidence only,
// never original identity/policy verification or an external delivery.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { mkdtempSync, realpathSync, chmodSync, rmSync, existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { readNativeDeliveryContext } from '../dist/approval-delivery-native.js';
const native = resolve(process.env.VERAXIV_TEST_GATEWAY_QUERY_BIN ?? 'enforcement/crypto/target/debug/veraxiv-gateway-query');
assert(existsSync(native), 'Build the scoped native gateway query client first');
const now = Date.parse('2026-10-16T00:00:00.000Z'), digest = 'sha256:' + 'a'.repeat(64);
const summary = { schema_version: '1.0', tenant_id: 'tenant', action_id: 'action', reviewer_principal_id: 'reviewer', reviewer_version: 1, action_digest: digest, decision_context_digest: digest, basis_decision_digest: digest, policy_bundle_digest: digest, activation_generation: 1, prepared_at: new Date(now).toISOString(), valid_until: new Date(now + 20000).toISOString(), verification: 'NATIVE_CURRENT_REVIEW_CONTEXT_VERIFIED', authorization: 'NONE' };
async function fixture(reply, work) {
    const directory = mkdtempSync(join(realpathSync('/tmp'), 'vrx-s38-query-')), path = join(directory, 'query.sock');
    chmodSync(directory, 0o700);
    const previous = Object.fromEntries(['VERAXIV_GATEWAY_QUERY_BIN', 'VERAXIV_GATEWAY_PEER_UID', 'VERAXIV_GATEWAY_SOCKET_GID'].map(key => [key, process.env[key]]));
    Object.assign(process.env, { VERAXIV_GATEWAY_QUERY_BIN: native, VERAXIV_GATEWAY_PEER_UID: String(process.getuid()), VERAXIV_GATEWAY_SOCKET_GID: 'private' });
    const frames = [], connections = new Set();
    const server = createServer(socket => { connections.add(socket); socket.on('close', () => connections.delete(socket)); let raw = Buffer.alloc(0); socket.on('data', part => raw = Buffer.concat([raw, part])); socket.on('end', () => { frames.push(raw.toString()); const body = Buffer.from(typeof reply === 'string' ? reply : JSON.stringify(reply)); socket.end(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`), body])); }); });
    try {
        await new Promise((resolve, reject) => { server.once('error', reject); server.listen(path, resolve); });
        chmodSync(path, 0o600);
        await work({ path, frames, read: (...args) => readNativeDeliveryContext(path, 'synthetic.original.proof', 'tenant', 'action', 'reviewer', () => now, ...args) });
    }
    finally {
        for (const socket of connections)
            socket.destroy();
        await new Promise(resolve => server.close(resolve));
        for (const [key, value] of Object.entries(previous))
            if (value === undefined)
                delete process.env[key];
            else
                process.env[key] = value;
        rmSync(directory, { recursive: true });
    }
}
test('native notification query uses checked peer and exact closed selector frame', async () => {
    await fixture(summary, async (f) => { const value = await f.read(); assert.equal(value.authorization, 'NONE'); assert.equal(value.decision_context_digest, digest); assert.equal(f.frames.length, 1); assert(f.frames[0].startsWith('POST /v1/actions/action/approval-delivery-context HTTP/1.1\r\nHost: veraxiv-rust\r\n')); const body = JSON.parse(f.frames[0].split('\r\n\r\n')[1]); assert.deepEqual(body, { schema_version: '1.0', reviewer_principal_id: 'reviewer' }); assert(Object.isFrozen(value)); });
});
test('native notification replies cannot substitute tenant action reviewer or permission', async () => {
    for (const change of [{ tenant_id: 'other' }, { action_id: 'other' }, { reviewer_principal_id: 'other' }, { authorization: 'ALLOW' }, { verification: 'VERIFIED_BY_DATABASE' }, { action_digest: 'invalid' }])
        await fixture({ ...summary, ...change }, async (f) => assert.rejects(f.read(), /NATIVE_NOTIFICATION_CONTEXT_UNAVAILABLE/));
});
test('native notification replies require bounded current lifetime and positive versions', async () => {
    for (const change of [{ prepared_at: new Date(now + 1).toISOString() }, { prepared_at: new Date(now - 31000).toISOString() }, { valid_until: new Date(now).toISOString() }, { valid_until: new Date(now + 31000).toISOString() }, { valid_until: 'bad-date' }, { activation_generation: 0 }, { reviewer_version: 0 }])
        await fixture({ ...summary, ...change }, async (f) => assert.rejects(f.read(), /NATIVE_NOTIFICATION_CONTEXT_UNAVAILABLE/));
});
test('native notification malformed duplicate oversized and extra disclosures fail closed', async () => {
    for (const value of ['[]', '{}', JSON.stringify(summary).replace('{', '{"authorization":"ALLOW",'), { ...summary, raw_evidence: 'must-not-disclose' }, 'x'.repeat(16385)])
        await fixture(value, async (f) => assert.rejects(f.read(), /NATIVE_NOTIFICATION_CONTEXT_UNAVAILABLE/));
});
test('native notification wrong kernel peer refuses before sending the original assertion', async () => {
    await fixture(summary, async (f) => { process.env.VERAXIV_GATEWAY_PEER_UID = String(process.getuid() + 1); await assert.rejects(f.read(), /NATIVE_NOTIFICATION_CONTEXT_UNAVAILABLE/); assert.equal(f.frames.length, 0); });
});
test('native notification rejects body identity and unsafe identifiers before private IPC', async () => {
    await fixture(summary, async (f) => { for (const [tenant, action, reviewer] of [['other/tenant', 'action', 'reviewer'], ['tenant', '../action', 'reviewer'], ['tenant', 'action', '*']])
        await assert.rejects(readNativeDeliveryContext(f.path, 'synthetic.original.proof', tenant, action, reviewer, () => now)); assert.equal(f.frames.length, 0); });
});

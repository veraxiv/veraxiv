// Real original-broker/gateway native clients and real private files; controlled
// peers/repository/provider replies qualify orchestration, not issuer truth.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { mkdtempSync, mkdirSync, chmodSync, chownSync, realpathSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { NativeSlackDeliveryPreparation, originalDeliveryAssertion } from '../dist/approval-delivery-preparation.js';
import { ApprovalDeliveryWorker } from '../dist/approval-delivery-worker.js';
const query = resolve(process.env.VERAXIV_TEST_GATEWAY_QUERY_BIN ?? 'enforcement/crypto/target/debug/veraxiv-gateway-query'), proof = resolve(process.env.VERAXIV_TEST_ASSERTION_QUERY_BIN ?? 'enforcement/crypto/target/debug/veraxiv-assertion-query');
assert(existsSync(query) && existsSync(proof), 'Build the two scoped native query clients first');
const at = Date.parse('2026-10-16T00:00:00.000Z'), digest = 'sha256:' + 'a'.repeat(64);
const claims = { schema_version: '1.0', provider: 'slack', installation_id: 'T123', tenant_id: 'tenant', action_id: 'action', action_digest: digest, decision_context_digest: digest, disposition: 'APPROVED', expires_at: Math.floor(at / 1000) + 10, nonce: 'n'.repeat(40) };
const lease = { tenantId: 'tenant', jobId: 'job', leaseId: 'lease', installationId: 'installed', installationGeneration: 1, claims };
const installed = { tenantId: 'tenant', installationId: 'installed', generation: 1, provider: 'slack', teamId: 'T123', channelId: 'C123', botId: 'B123' };
const summary = { schema_version: '1.0', tenant_id: 'tenant', action_id: 'action', reviewer_principal_id: 'reviewer', reviewer_version: 1, action_digest: digest, decision_context_digest: digest, basis_decision_digest: digest, policy_bundle_digest: digest, activation_generation: 1, prepared_at: new Date(at).toISOString(), valid_until: new Date(at + 20000).toISOString(), verification: 'NATIVE_CURRENT_REVIEW_CONTEXT_VERIFIED', authorization: 'NONE' };
async function fixture(options, work) {
    const directory = mkdtempSync(join(realpathSync('/tmp'), 'vrx-s38-prepare-'));
    chmodSync(directory, 0o700);
    for (const [name, mode] of [['broker', 0o710], ['gateway', 0o700], ['private', 0o700]]) {
        mkdirSync(join(directory, name));
        chmodSync(join(directory, name), mode);
    }
    const brokerPath = join(directory, 'broker', 'b.sock'), gatewayPath = join(directory, 'gateway', 'g.sock'), profilePath = join(directory, 'private', 'profile.json'), tokenPath = join(directory, 'private', 'token'), secretPath = join(directory, 'private', 'secret');
    writeFileSync(tokenPath, 'xoxb-synthetic-private-token', { mode: 0o600 });
    writeFileSync(secretPath, Buffer.alloc(32, 7), { mode: 0o600 });
    const profile = { schema_version: '1.0', tenant_id: 'tenant', team_id: 'T123', channel_id: 'C123', bot_id: 'B123', console_url: 'https://console.example.invalid/console', bot_token_file: tokenPath, action_secret_file: secretPath };
    writeFileSync(profilePath, JSON.stringify(profile), { mode: 0o600 });
    const previous = Object.fromEntries(['VERAXIV_GATEWAY_QUERY_BIN', 'VERAXIV_GATEWAY_PEER_UID', 'VERAXIV_GATEWAY_SOCKET_GID'].map(key => [key, process.env[key]]));
    Object.assign(process.env, { VERAXIV_GATEWAY_QUERY_BIN: query, VERAXIV_GATEWAY_PEER_UID: String(process.getuid()), VERAXIV_GATEWAY_SOCKET_GID: 'private' });
    const brokerRequests = [], gatewayRequests = [], http = [], connections = new Set();
    let now = at;
    function server(kind) {
        return createServer(socket => {
            connections.add(socket);
            socket.on('close', () => connections.delete(socket));
            let raw = Buffer.alloc(0);
            socket.on('data', part => raw = Buffer.concat([raw, part]));
            socket.on('end', () => {
                if (kind === 'broker') {
                    brokerRequests.push(raw);
                    const body = Buffer.from(JSON.stringify(options.brokerReply ?? { schema_version: '1.0', assertion: 'synthetic.original.proof' })), length = Buffer.alloc(4);
                    length.writeUInt32BE(body.length);
                    socket.end(Buffer.concat([length, body]));
                }
                else {
                    gatewayRequests.push(raw.toString());
                    const body = Buffer.from(JSON.stringify({ ...summary, ...options.native }));
                    socket.end(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`), body]));
                }
            });
        });
    }
    const broker = server('broker'), gateway = server('gateway');
    let prepared;
    try {
        for (const [server, path, mode] of [[broker, brokerPath, 0o660], [gateway, gatewayPath, 0o600]]) {
            await new Promise((resolve, reject) => { server.once('error', reject); server.listen(path, resolve); });
            chmodSync(path, mode);
        }
        chownSync(join(directory, 'broker'), process.getuid(), process.getgid());
        chownSync(brokerPath, process.getuid(), process.getgid());
        const source = { binary: proof, socketPath: brokerPath, peerUid: process.getuid(), socketGid: process.getgid(), ...options.source };
        const transport = async (url, init) => { http.push({ url, init }); return Response.json(url.endsWith('/auth.test') ? { ok: true, team_id: 'T123', bot_id: 'B123' } : { ok: true, channel: 'C123', ts: '1000.1' }); };
        const preparation = new NativeSlackDeliveryPreparation({ reviewerGeneration: async () => options.bindingGeneration ?? null, currentInstallation: async () => options.installation === null ? null : { ...installed, ...options.installation } }, [{ tenantId: 'tenant', installationId: 'installed', reviewerPrincipalId: 'reviewer', profilePath, consoleURL: profile.console_url }], source, gatewayPath, transport, () => now);
        await work({ preparation, source, brokerRequests, gatewayRequests, http, profilePath, clock: value => now = value, prepare: async (input = lease) => { prepared = await preparation.prepare(input); return prepared; } });
    }
    finally {
        prepared?.dispose();
        for (const socket of connections)
            socket.destroy();
        await Promise.all([broker, gateway].map(server => new Promise(resolve => server.close(resolve))));
        for (const [key, value] of Object.entries(previous))
            if (value === undefined)
                delete process.env[key];
            else
                process.env[key] = value;
        rmSync(directory, { recursive: true });
    }
}
test('native Slack preparation gets a fresh original broker proof and binds one exact prepared send', async () => {
    await fixture({}, async (f) => {
        const prepared = await f.prepare();
        assert.equal(f.brokerRequests.length, 1);
        assert.equal(f.gatewayRequests.length, 1);
        const frame = f.brokerRequests[0];
        assert.equal(frame.readUInt32BE(0), frame.length - 4);
        assert.deepEqual(JSON.parse(frame.subarray(4)), { schema_version: '1.0', operation: 'get-workload-assertion' });
        assert(f.gatewayRequests[0].includes('Authorization: Bearer synthetic.original.proof'));
        assert.deepEqual(await prepared.send(claims), { status: 'SENT', channelId: 'C123', messageId: '1000.1', approvalAuthority: 'NONE' });
        await assert.rejects(prepared.send(claims));
        assert.equal(f.http.length, 2);
        assert.equal(JSON.stringify(f.preparation), '{}');
    });
});
test('native Slack preparation refuses absent disconnected or substituted installation before proof acquisition', async () => {
    for (const installation of [null, { tenantId: 'other' }, { installationId: 'other' }, { generation: 2 }, { provider: 'teams' }, { teamId: 'T999' }])
        await fixture({ installation }, async (f) => { await assert.rejects(f.prepare(), /APPROVAL_DELIVERY_PREPARATION_UNAVAILABLE/); assert.equal(f.brokerRequests.length, 0); assert.equal(f.gatewayRequests.length, 0); assert.equal(f.http.length, 0); });
});
test('native Slack preparation refuses invalid original broker replies without token fallback or delivery', async () => {
    for (const brokerReply of [{ schema_version: '1.0', assertion: 'unsigned' }, { schema_version: '1.0', assertion: 'synthetic.original.proof', tenant_id: 'other' }])
        await fixture({ brokerReply }, async (f) => { await assert.rejects(f.prepare(), /APPROVAL_DELIVERY_PREPARATION_UNAVAILABLE/); assert.equal(f.gatewayRequests.length, 0); assert.equal(f.http.length, 0); });
    await fixture({ source: { peerUid: process.getuid() + 1 } }, async (f) => { await assert.rejects(originalDeliveryAssertion(f.source)); assert.equal(f.brokerRequests.length, 0); });
});
test('native Slack preparation rejects changed digests reviewer permission or insufficient lifetime before provider HTTP', async () => {
    for (const native of [{ action_digest: 'sha256:' + 'b'.repeat(64) }, { decision_context_digest: 'sha256:' + 'b'.repeat(64) }, { reviewer_principal_id: 'other' }, { authorization: 'ALLOW' }, { valid_until: new Date(at + 5000).toISOString() }])
        await fixture({ native }, async (f) => { await assert.rejects(f.prepare()); assert.equal(f.http.length, 0); });
});
test('prepared send rejects claim substitution disposal and native deadline expiry', async () => {
    await fixture({}, async (f) => { const prepared = await f.prepare(); await assert.rejects(prepared.send({ ...claims, action_digest: 'sha256:' + 'b'.repeat(64) })); assert.equal(f.http.length, 0); f.clock(at + 11000); assert.deepEqual(await prepared.send(claims), { status: 'REJECTED', approvalAuthority: 'NONE' }); assert.equal(f.http.length, 0); });
    await fixture({}, async (f) => { const prepared = await f.prepare(); prepared.dispose(); await assert.rejects(prepared.send(claims)); assert.equal(f.http.length, 0); });
});
test('private profile pin mismatch and expired or unconfigured jobs cannot reach provider HTTP', async () => {
    await fixture({}, async (f) => { chmodSync(f.profilePath, 0o644); await assert.rejects(f.prepare(), /SLACK_PRIVATE_CONFIGURATION_UNAVAILABLE/); assert.equal(f.http.length, 0); });
    await fixture({}, async (f) => { for (const input of [{ ...lease, installationId: 'other' }, { ...lease, claims: { ...claims, expires_at: Math.floor(at / 1000) } }])
        await assert.rejects(f.prepare(input)); assert.equal(f.brokerRequests.length, 0); assert.equal(f.http.length, 0); });
});
test('outbox begin refusal disposes concrete native preparation without sending a message', async () => {
    await fixture({}, async (f) => { let finished = false; const worker = new ApprovalDeliveryWorker({ claim: async () => lease, begin: async () => false, finish: async () => { finished = true; } }, f.preparation); assert.equal(await worker.deliver('tenant', 'job'), 'DEFERRED'); assert.equal(f.brokerRequests.length, 1); assert.equal(f.gatewayRequests.length, 1); assert.equal(f.http.length, 0); assert.equal(finished, false); });
});

test('assigned claims require the pinned native reviewer before proof acquisition and preserve exact signed input',async()=>{await fixture({},async f=>{const input={...lease,claims:{...claims,schema_version:'1.1',reviewer_principal_id:'other'}};await assert.rejects(f.prepare(input));assert.equal(f.brokerRequests.length,0);const good={...lease,claims:{...claims,schema_version:'1.1',reviewer_principal_id:'reviewer'}};const prepared=await f.prepare(good);assert.equal((await prepared.send(good.claims)).status,'SENT');assert.equal(f.brokerRequests.length,1);});});

test('managed generation preparation preserves the exact versioned claims for one send',async()=>{await fixture({bindingGeneration:7},async f=>{const input={...lease,claims:{...claims,schema_version:'1.2',reviewer_principal_id:'reviewer',binding_generation:7}};const prepared=await f.prepare(input);assert.equal((await prepared.send(input.claims)).status,'SENT');assert.equal(f.brokerRequests.length,1);assert.equal(f.http.length,2);});});
test('changed revoked or downgraded reviewer generations refuse before original proof or credentials',async()=>{for(const [bindingGeneration,inputClaims] of [[8,{...claims,schema_version:'1.2',reviewer_principal_id:'reviewer',binding_generation:7}],[null,{...claims,schema_version:'1.2',reviewer_principal_id:'reviewer',binding_generation:7}],[7,claims],[7,{...claims,schema_version:'1.1',reviewer_principal_id:'reviewer'}],[7,{...claims,schema_version:'1.2',reviewer_principal_id:'other',binding_generation:7}]])await fixture({bindingGeneration},async f=>{await assert.rejects(f.prepare({...lease,claims:inputClaims}));assert.equal(f.brokerRequests.length,0);assert.equal(f.gatewayRequests.length,0);assert.equal(f.http.length,0);});});

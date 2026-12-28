// Real native validation/peer/HTTP; the gateway context is a controlled fixture,
// not original IdP, secret-source, admission or delivery evidence.
import {ActionProposalService} from '../dist/action-proposals.js';
import {createControlServer} from '../dist/server.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { resolve } from 'node:path';
import { createServer } from 'node:net';
import { mkdtempSync, realpathSync, chmodSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { applicationSecretNormalizationInput, normalizeApplicationSecret } from '../dist/application-secret-normalization.js';
const validator = resolve('enforcement/crypto/target/debug/veraxiv-validate');
const digest = c => 'sha256:' + c.repeat(64);
const input = () => ({ idempotency_key: 'create-a', native_request: { secret_id:'secret-a',purpose:'ticket-context' }, delegation_chain: [{ id: 'create-grant', digest: digest('d') }], task_refs: [{ id: 'ticket-a', digest: digest('e') }], artifact_refs: [{id:'manifest-a',digest:digest('a')}], context_refs: [] });
const bytes = value => Buffer.from(JSON.stringify(value));
test('actual native validator accepts exact bounded application-secret request without credentials', () => assert.deepEqual(applicationSecretNormalizationInput(bytes(input()), validator), input()));
test('application-secret input rejects identity UID ETag current state credential and action overrides', () => { for (const field of ['tenant_id', 'principal_id', 'action_id', 'token'])
    assert.throws(() => applicationSecretNormalizationInput(bytes({ ...input(), [field]: 'injected' }), validator)); for (const field of ['version_id', 'object_digest', 'recipient_principal_id', 'credential_file', 'command'])
    assert.throws(() => applicationSecretNormalizationInput(bytes({ ...input(), native_request: { ...input().native_request, [field]: 'injected' } }), validator)); });
test('duplicate raw fields trailing JSON missing delegation and malformed references refuse', () => { const raw = JSON.stringify(input()); for (const value of [raw.replace('{', '{"idempotency_key":"hidden",'), raw + '{}', JSON.stringify({ ...input(), delegation_chain: [] }), JSON.stringify({ ...input(), task_refs: [{ id: 'ticket-a', digest: 'invalid' }] })])
    assert.throws(() => applicationSecretNormalizationInput(Buffer.from(value), validator)); });
test('application-secret byte bound missing gateway validator and duplicate bearer remain failures', async () => { assert.throws(() => applicationSecretNormalizationInput(Buffer.alloc(32769), validator), /BODY_TOO_LARGE/); assert.throws(() => applicationSecretNormalizationInput(bytes(input()), '/nonexistent-validator'), /NORMALIZER_UNAVAILABLE/); await assert.rejects(normalizeApplicationSecret({}, undefined, validator), /NORMALIZER_UNAVAILABLE/); for (const rawHeaders of [[], ['Authorization', 'Basic x'], ['Authorization', 'Bearer a', 'Authorization', 'Bearer b']]) {
    const request = Readable.from([bytes(input())]);
    request.rawHeaders = rawHeaders;
    await assert.rejects(normalizeApplicationSecret(request, '/unused', validator), /AUTHENTICATION_FAILED/);
} });
async function checkedFixture(t, change = () => { }) { const directory = realpathSync(mkdtempSync('/tmp/vrx-secret-normalize-')); chmodSync(directory, 0o700); const socket = join(directory, 'gateway.sock'), seen = []; const keys = ['VERAXIV_GATEWAY_QUERY_BIN', 'VERAXIV_GATEWAY_PEER_UID', 'VERAXIV_GATEWAY_SOCKET_GID']; const saved = Object.fromEntries(keys.map(key => [key, process.env[key]])); Object.assign(process.env, { VERAXIV_GATEWAY_QUERY_BIN: resolve('enforcement/crypto/target/debug/veraxiv-gateway-query'), VERAXIV_GATEWAY_PEER_UID: String(process.geteuid()), VERAXIV_GATEWAY_SOCKET_GID: 'private' }); const server = createServer(stream => { const chunks = []; stream.on('data', chunk => chunks.push(chunk)); stream.on('end', () => { const raw = Buffer.concat(chunks).toString(); seen.push(raw); const body = JSON.parse(raw.split('\r\n\r\n')[1]); const action = { schema_version: '1.0', kind: 'action-intent', tenant_id: 'tenant-server', organization_id: 'org-server', principal_id: 'principal-server', action_id: body.action_id, created_at: '2026-10-15T00:00:00.000Z', expires_at: '2026-10-15T00:05:00.000Z', idempotency_key: body.idempotency_key, delegation_chain: body.delegation_chain, task_refs: body.task_refs, artifact_refs: body.artifact_refs, context_refs: body.context_refs, normalizer_id: 'native-application-secret-read', normalizer_version: '1.0', action_type: 'secret.read', agent_id:'agent-a',agent_instance_id:'instance-a',resource: { provider:'veraxiv_private',type:'application_secret',namespace:'workspace-data',secret_id:body.native_request.secret_id,environment:'sandbox' }, parameters: {version_id:'sv-'+'a'.repeat(32),object_digest:digest('b'),purpose:body.native_request.purpose,recipient_principal_id:'principal-server',data_class:'APPLICATION_DATA',delivery_mode:'ORIGINAL_WORKLOAD_ONCE',source_configuration_reference:'application-secret-'+'a'.repeat(64)} }; change(action); const payload = JSON.stringify({ action_intent: action }); stream.end(`HTTP/1.1 200 OK\r\nContent-Length: ${Buffer.byteLength(payload)}\r\nConnection: close\r\n\r\n${payload}`); }); }); await new Promise(resolve => server.listen(socket, resolve)); chmodSync(socket, 0o600); t.after(async () => { await new Promise(resolve => server.close(resolve)); rmSync(directory, { recursive: true, force: true }); for (const key of keys) {
    if (saved[key] === undefined)
        delete process.env[key];
    else
        process.env[key] = saved[key];
} }); const request = Readable.from([bytes(input())]); request.rawHeaders = ['Authorization', 'Bearer original-workload-proof']; return { request, socket, seen }; }
test('normalization uses actual checked native peer transport and returns only bound proposal', async (t) => { const fixture = await checkedFixture(t); const result = await normalizeApplicationSecret(fixture.request, fixture.socket, validator); assert.equal(result.status, 200); assert.equal(result.body.proposal.action_type, 'secret.read'); assert.equal(result.body.proposal.normalizer_id, 'native-application-secret-read'); assert.equal(result.body.proposal.principal_id, undefined); assert.equal(result.body.proposal.tenant_id, undefined); assert.equal(fixture.seen.length, 1); assert.match(fixture.seen[0], /^POST \/v1\/actions\/normalize\/native-application-secret-read HTTP\/1.1/); assert.match(fixture.seen[0], /Authorization: Bearer original-workload-proof/); });
test('changed target refuses a native-shaped response', async (t) => { const fixture = await checkedFixture(t, action => { action.resource.secret_id = 'other-secret'; }); await assert.rejects(normalizeApplicationSecret(fixture.request, fixture.socket, validator), /NORMALIZER_BAD_RESPONSE/); assert.equal(fixture.seen.length, 1); });
test('changed submitted references refuse independently of target binding', async (t) => { const fixture = await checkedFixture(t, action => { action.task_refs = [{ id: 'other-ticket', digest: digest('f') }]; }); await assert.rejects(normalizeApplicationSecret(fixture.request, fixture.socket, validator), /NORMALIZER_BAD_RESPONSE/); assert.equal(fixture.seen.length, 1); });

test('public application-secret normalization HTTP route forwards one original proof without console identity fallback',async(t)=>{
 const fixture=await checkedFixture(t);let consoleCalls=0;
 const api=createControlServer({}, {authenticate:async()=>{consoleCalls++;throw Error('unexpected console fallback');}},undefined,undefined,undefined,new ActionProposalService({},'/unused-identity.sock',validator,fixture.socket));
 await new Promise(resolve=>api.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>{api.close(resolve);api.closeAllConnections();}));
 const endpoint=`http://127.0.0.1:${api.address().port}/v1/actions/normalize/native-application-secret-read`;
 const options={method:'POST',headers:{authorization:'Bearer original-workload-proof','content-type':'application/json'},body:JSON.stringify(input())};
 const response=await fetch(endpoint,options);assert.equal(response.status,200);assert.equal((await response.json()).proposal.action_type,'secret.read');assert.equal(consoleCalls,0);assert.equal(fixture.seen.length,1);
 assert.equal((await fetch(endpoint+'?tenant_id=other',options)).status,400);assert.equal(fixture.seen.length,1);
});

test('a changed native-shaped recipient is rejected before returning the proposal',async(t)=>{const f=await checkedFixture(t,a=>{a.parameters.recipient_principal_id='other-principal';});await assert.rejects(normalizeApplicationSecret(f.request,f.socket,validator),/NORMALIZER_BAD_RESPONSE/);});

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, writeFileSync, chmodSync, symlinkSync, linkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { loadTeamsReviewDelivery } from '../dist/teams-review-configuration.js';
const pin = { tenantId: 'tenant-a', teamsTenantId: '11111111-2222-3333-4444-555555555555', appId: '55555555-4444-3333-2222-111111111111', botId: '28:55555555-4444-3333-2222-111111111111', conversationId: '19:owned@thread.v2', serviceURL: 'https://smba.trafficmanager.net/teams/', consoleURL: 'https://console.example.invalid/console' };
const claims = { schema_version: '1.0', provider: 'teams', installation_id: pin.teamsTenantId, tenant_id: pin.tenantId, action_id: 'action', action_digest: 'sha256:' + 'a'.repeat(64), decision_context_digest: 'sha256:' + 'b'.repeat(64), disposition: 'APPROVED', expires_at: 1100, nonce: 'n'.repeat(40) };
const unavailable = { message: 'TEAMS_PRIVATE_CONFIGURATION_UNAVAILABLE' };
function fixture() {
    const directory = realpathSync(mkdtempSync(join(tmpdir(), 'vrx-teams-profile-')));
    chmodSync(directory, 0o700);
    const path = join(directory, 'profile.json'), token = join(directory, 'token.json'), secret = join(directory, 'secret');
    const profile = { schema_version: '1.0', tenant_id: pin.tenantId, teams_tenant_id: pin.teamsTenantId, app_id: pin.appId, bot_id: pin.botId, conversation_id: pin.conversationId, service_url: pin.serviceURL, console_url: pin.consoleURL, access_token_file: token, action_secret_file: secret };
    const credential = { schema_version: '1.0', app_id: pin.appId, teams_tenant_id: pin.teamsTenantId, access_token: 'synthetic-private-access-token', expires_at: 4000 };
    const save = () => writeFileSync(path, JSON.stringify(profile), { mode: 0o600 }), saveToken = () => writeFileSync(token, JSON.stringify(credential), { mode: 0o600 });
    save();
    saveToken();
    writeFileSync(secret, Buffer.alloc(32, 7), { mode: 0o600 });
    const calls = [], transport = async (url, init) => { calls.push({ url, init }); return Response.json({ id: 'activity' }); };
    return { directory, path, token, secret, profile, credential, save, saveToken, calls, load: () => loadTeamsReviewDelivery(path, pin, transport, () => 1000), close: () => rmSync(directory, { recursive: true, force: true }) };
}
test('Teams private profile loads exact installed pins and bounded separate credential files', async () => {
    const f = fixture();
    let sender;
    try {
        sender = f.load();
        assert.equal((await sender.send(claims)).status, 'SENT');
        assert.equal(f.calls.length, 1);
        assert.equal(f.calls[0].init.headers.Authorization, 'Bearer synthetic-private-access-token');
        sender.dispose();
        await assert.rejects(sender.send(claims), /TEAMS_DELIVERY_UNAVAILABLE/);
    }
    finally {
        sender?.dispose();
        f.close();
    }
});
test('Teams profile cannot replace any authorized installation pin', () => {
    const f = fixture();
    try {
        for (const key of ['tenant_id', 'teams_tenant_id', 'app_id', 'bot_id', 'conversation_id', 'service_url', 'console_url']) {
            const value = f.profile[key];
            f.profile[key] = value + '-other';
            f.save();
            assert.throws(f.load, unavailable);
            f.profile[key] = value;
        }
        assert.equal(f.calls.length, 0);
    }
    finally {
        f.close();
    }
});
test('Teams credentials must match installed app tenant and finite token lifetime', () => {
    const f = fixture();
    try {
        for (const change of [{ app_id: 'other' }, { teams_tenant_id: 'other' }, { expires_at: 1000 }, { expires_at: 100000 }, { expires_at: '4000' }, { access_token: 'short' }, { access_token: 'bad\ncredential' }]) {
            const original = { ...f.credential };
            Object.assign(f.credential, change);
            f.saveToken();
            assert.throws(f.load, unavailable);
            Object.assign(f.credential, original);
        }
        assert.equal(f.calls.length, 0);
    }
    finally {
        f.close();
    }
});
test('Teams profile and credentials reject duplicate unknown malformed and oversized JSON', () => {
    const f = fixture();
    try {
        for (const file of [f.path, f.token]) {
            const original = file === f.path ? JSON.stringify(f.profile) : JSON.stringify(f.credential);
            for (const text of [original.replace('{', '{"schema_version":"hidden",'), original.replace('{', '{"inline_secret":"refused",'), Buffer.from([0xff]), 'x'.repeat(16385), '[]']) {
                writeFileSync(file, text);
                assert.throws(f.load, unavailable);
            }
            file === f.path ? f.save() : f.saveToken();
        }
        assert.equal(f.calls.length, 0);
    }
    finally {
        f.close();
    }
});
test('Teams private files and containing directory reject public permissions', () => {
    const f = fixture();
    try {
        for (const file of [f.path, f.token, f.secret]) {
            chmodSync(file, 0o644);
            assert.throws(f.load, unavailable);
            chmodSync(file, 0o600);
        }
        chmodSync(f.directory, 0o755);
        assert.throws(f.load, unavailable);
        assert.equal(f.calls.length, 0);
    }
    finally {
        f.close();
    }
});
test('Teams symlink hardlink and aliased credential paths are refused', () => {
    const f = fixture();
    try {
        const symbolic = join(f.directory, 'symbolic');
        symlinkSync(f.token, symbolic);
        f.profile.access_token_file = symbolic;
        f.save();
        assert.throws(f.load, unavailable);
        f.profile.access_token_file = f.token;
        f.profile.action_secret_file = f.token;
        f.save();
        assert.throws(f.load, unavailable);
        f.profile.action_secret_file = f.secret;
        f.save();
        linkSync(f.token, join(f.directory, 'hardlink'));
        assert.throws(f.load, unavailable);
        assert.equal(f.calls.length, 0);
    }
    finally {
        f.close();
    }
});
test('Teams nonregular FIFO credential is rejected without blocking', () => {
    const f = fixture();
    try {
        const fifo = join(f.directory, 'fifo'), created = spawnSync('mkfifo', [fifo], { timeout: 1000 });
        assert.equal(created.status, 0);
        f.profile.access_token_file = fifo;
        f.save();
        const began = Date.now();
        assert.throws(f.load, unavailable);
        assert(Date.now() - began < 1000);
        assert.equal(f.calls.length, 0);
    }
    finally {
        f.close();
    }
});

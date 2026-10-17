import test from 'node:test';
import assert from 'node:assert/strict';
import { TeamsReviewDelivery } from '../dist/teams-review-delivery.js';
const config = { tenantId: 'tenant-a', teamsTenantId: '11111111-2222-3333-4444-555555555555', appId: '55555555-4444-3333-2222-111111111111', botId: '28:55555555-4444-3333-2222-111111111111', conversationId: '19:owned@thread.v2', serviceURL: 'https://smba.trafficmanager.net/teams/', consoleURL: 'https://console.example.invalid/console', accessToken: Buffer.from('synthetic-private-access-token'), tokenExpiresAt: 4000, actionSecret: Buffer.alloc(32, 7) };
const claims = { schema_version: '1.0', provider: 'teams', installation_id: config.teamsTenantId, tenant_id: 'tenant-a', action_id: 'action-1', action_digest: 'sha256:' + 'a'.repeat(64), decision_context_digest: 'sha256:' + 'b'.repeat(64), disposition: 'APPROVED', expires_at: 1100, nonce: 'n'.repeat(40) };
function fixture(options = {}) { const calls = []; let now = 1000; const delivery = new TeamsReviewDelivery({ ...config, ...options.config }, async (url, init) => { calls.push({ url, init }); assert.equal(init.method, 'POST'); assert.equal(init.redirect, 'error'); assert(init.signal instanceof AbortSignal); if (options.error)
    throw Error('sensitive provider diagnostic'); if (options.late)
    now = 1200; return new Response(options.raw ?? JSON.stringify({ id: 'activity-123' }), { status: options.status ?? 201, headers: { 'content-type': options.contentType ?? 'application/json' } }); }, () => now); return { delivery, calls }; }
test('Teams sends one pinned existing-conversation card with exact signed context and no authority', async () => {
    const { delivery, calls } = fixture();
    try {
        assert.deepEqual(await delivery.send(claims), { status: 'SENT', conversationId: config.conversationId, messageId: 'activity-123', approvalAuthority: 'NONE' });
        assert.equal(calls.length, 1);
        assert.equal(calls[0].url, 'https://smba.trafficmanager.net/teams/v3/conversations/19%3Aowned%40thread.v2/activities');
        const body = JSON.parse(calls[0].init.body);
        assert.equal(body.from.id, config.botId);
        assert.equal(body.channelData.tenant.id, config.teamsTenantId);
        assert.equal(body.conversation.id, config.conversationId);
        const card = body.attachments[0].content;
        assert.equal(card.body[1].facts[1].value, claims.action_digest);
        assert.equal(card.actions[0].verb, 'veraxivReview');
        assert(card.actions[0].data.veraxiv_review_token.length > 64);
        assert.equal(card.actions[1].url, config.consoleURL+"?mode=live&action=action-1&workspace=tenant-a");
        assert(!JSON.stringify(delivery).includes('synthetic-private'));
        assert(!JSON.stringify(body).includes('synthetic-private'));
    }
    finally {
        delivery.dispose();
    }
});
test('Teams refuses tenant installation provider expiry and unknown destination claims before HTTP', async () => {
    const { delivery, calls } = fixture();
    try {
        for (const change of [{ tenant_id: 'other' }, { installation_id: 'other' }, { provider: 'slack' }, { expires_at: 1000 }, { expires_at: 1301 }, { conversation_id: 'other' }, { action_digest: 'invalid' }])
            await assert.rejects(delivery.send({ ...claims, ...change }), /TEAMS_DELIVERY_CONTEXT_INVALID/);
        assert.equal(calls.length, 0);
    }
    finally {
        delivery.dispose();
    }
});
test('Teams private configuration refuses SSRF redirects unsafe identities and stale credentials', () => {
    for (const change of [{ serviceURL: 'https://attacker.invalid/teams/' }, { serviceURL: 'https://smba.trafficmanager.net.evil.invalid/teams/' }, { serviceURL: 'http://smba.trafficmanager.net/teams/' }, { serviceURL: 'https://smba.trafficmanager.net/teams/?next=evil' }, { serviceURL: 'https://smba.trafficmanager.net/amer/' }, { consoleURL: 'https://console.example.invalid/?secret=1' }, { botId: '28:other' }, { conversationId: '../../other' }, { tokenExpiresAt: 1000 }, { tokenExpiresAt: 100000 }, { accessToken: Buffer.from('bad\ncredential') }, { actionSecret: Buffer.alloc(10) }])
        assert.throws(() => fixture({ config: change }), /TEAMS_DELIVERY_CONFIGURATION_INVALID/);
});
test('Teams explicit provider rejection is not sent and has no automatic retry', async () => {
    for (const status of [400, 401, 403, 404, 410, 429]) {
        const { delivery, calls } = fixture({ status });
        try {
            assert.deepEqual(await delivery.send(claims), { status: 'REJECTED', approvalAuthority: 'NONE' });
            assert.equal(calls.length, 1);
        }
        finally {
            delivery.dispose();
        }
    }
});
test('Teams server loss malformed or oversized responses remain unknown without replay', async () => {
    for (const options of [{ error: true }, { status: 500 }, { status: 302 }, { raw: '{"id":"one","id":"two"}' }, { raw: '{"id":42}' }, { raw: '[]' }, { raw: 'x'.repeat(32769) }, { raw: Buffer.from([0xff]) }, { contentType: 'text/html' }, { late: true }]) {
        const { delivery, calls } = fixture(options);
        try {
            assert.deepEqual(await delivery.send(claims), { status: 'OUTCOME_UNKNOWN', approvalAuthority: 'NONE' });
            assert.equal(calls.length, 1);
        }
        finally {
            delivery.dispose();
        }
    }
});
test('Teams response stream cancellation on disposal cannot become SENT', async () => {
    let entered, closed = false;
    const started = new Promise(resolve => entered = resolve);
    const delivery = new TeamsReviewDelivery(config, async () => new Response(new ReadableStream({ start() { entered(); }, cancel() { closed = true; } }), { status: 201, headers: { 'content-type': 'application/json' } }), () => 1000);
    const pending = delivery.send(claims);
    await started;
    await new Promise(resolve => setImmediate(resolve));
    delivery.dispose();
    assert.deepEqual(await pending, { status: 'OUTCOME_UNKNOWN', approvalAuthority: 'NONE' });
    assert.equal(closed, true);
    await assert.rejects(delivery.send(claims), /TEAMS_DELIVERY_UNAVAILABLE/);
});
test('Teams pins and private token bytes are copied before caller mutation', async () => {
    const original = { ...config, accessToken: Buffer.from(config.accessToken), actionSecret: Buffer.from(config.actionSecret) }, calls = [];
    const delivery = new TeamsReviewDelivery(original, async (url, init) => { calls.push({ url, init }); return Response.json({ id: 'activity' }); }, () => 1000);
    try {
        original.conversationId = 'other';
        original.teamsTenantId = 'other';
        original.accessToken.fill(0);
        original.actionSecret.fill(0);
        await delivery.send(claims);
        assert(calls[0].url.includes('19%3Aowned'));
        assert.equal(calls[0].init.headers.Authorization, 'Bearer synthetic-private-access-token');
    }
    finally {
        delivery.dispose();
    }
});

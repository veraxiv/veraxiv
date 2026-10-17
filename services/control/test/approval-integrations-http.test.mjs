import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createControlServer } from "../dist/server.js";
import { ApprovalChannelWebhookService, signReviewActionToken } from "../dist/approval-integrations.js";

const signingSecret = Buffer.alloc(32, 2);
const actionSecret = Buffer.alloc(32, 3);

function testPool() {
  const writes = [];
  const client = {
    async query(sql, params = []) {
      if (sql === "BEGIN" || sql === "COMMIT" || sql === "ROLLBACK" || sql.startsWith("SELECT set_config")) return { rows: [], rowCount: 0 };
      if(sql.includes('resolve_managed_channel_reviewer'))return {rows:[{candidate:null}]};if(sql.includes('resolve_approval_channel_reviewer')) return { rows: [{ tenant_id: "tenant-a", principal_id: "reviewer-a", roles: ["release-manager"], active: true }], rowCount: 1 };
      if (sql.includes("read_approval_channel_handoff")) return { rows: [{ provider: "slack", installation_id: "team-1", provider_event_id: "event-1", tenant_id: "tenant-a", reviewer_principal_id: "reviewer-a", action_id: "act-1", action_digest: `sha256:${"a".repeat(64)}`, decision_context_digest: `sha256:${"b".repeat(64)}`, disposition: "APPROVED", expires_at: new Date(Date.now() + 60_000) }], rowCount: 1 };
      if (sql.includes("INSERT INTO vrx_control.approval_channel_handoffs")) {
        writes.push({ sql, params }); return { rows: [{ accepted: true }], rowCount: 1 };
      }
      throw new Error(`unexpected SQL: ${sql}`);
    },
    release() {},
  };
  return { writes, pool: { connect: async () => client, query: client.query } };
}

function slackRequest() {
  const claims = { schema_version: "1.0", provider: "slack", installation_id: "team-1", tenant_id: "tenant-a", action_id: "act-1",
    action_digest: `sha256:${"a".repeat(64)}`, decision_context_digest: `sha256:${"b".repeat(64)}`, disposition: "APPROVED",
    expires_at: Math.floor(Date.now() / 1000) + 60, nonce: "n".repeat(40) };
  const token = signReviewActionToken(actionSecret, claims);
  const payload = { type: "block_actions", team: { id: "team-1" }, user: { id: "U1" }, actions: [{ action_id: "veraxiv_review", action_ts: "1720000000.123", value: token }] };
  const raw = Buffer.from(new URLSearchParams({ payload: JSON.stringify(payload) }).toString());
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = "v0=" + createHmac("sha256", signingSecret).update(Buffer.concat([Buffer.from(`v0:${timestamp}:`), raw])).digest("hex");
  return { raw, timestamp, signature };
}

test("public Slack webhook route requires provider authentication and records only a browser-step-up handoff", async (t) => {
  const { pool, writes } = testPool();
  let controlAuthCalls = 0;
  const service = new ApprovalChannelWebhookService({ slack: { signingSecret, actionSecret }, consoleURL: "https://console.example.test/console" }, pool);
  const server = createControlServer({}, { authenticate: async () => { controlAuthCalls++; throw new Error("unexpected control auth"); } }, undefined, undefined, undefined, undefined, undefined, undefined, service);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  const { raw, timestamp, signature } = slackRequest();
  const response = await fetch(`http://127.0.0.1:${address.port}/v1/integrations/slack/approval`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": timestamp, "x-slack-signature": signature }, body: raw,
  });
  const body = await response.json();
  assert.equal(response.status, 200);
  assert.deepEqual([body.status, body.requires_browser_step_up, body.approval_authority], ["REVIEW_HANDOFF_RECORDED", true, "NONE"]);
  assert.match(body.handoff_id, /^[0-9a-f]{64}$/);
  assert.equal(body.review_url, `https://console.example.test/console?mode=live&handoff_id=${body.handoff_id}`);
  assert.equal(controlAuthCalls, 0, "provider auth is verified before the human browser-auth boundary");
  assert.equal(writes.length, 1);
  assert.match(writes[0].sql, /approval_channel_handoffs/);
  assert.doesNotMatch(writes[0].sql, /vrx_approval\.approvals/);
});

test("provider handoff links require a fixed HTTPS console origin without query or fragment", async () => {
  const { pool } = testPool();
  assert.throws(() => new ApprovalChannelWebhookService({ consoleURL: "javascript:alert(1)" }, pool), /APPROVAL_CONSOLE_URL_INVALID/);
  assert.throws(() => new ApprovalChannelWebhookService({ consoleURL: "https://console.example.test/console?tenant=forged" }, pool), /APPROVAL_CONSOLE_URL_INVALID/);
});

test("unconfigured provider callbacks fail closed without invoking a placeholder verifier", async (t) => {
  const { pool } = testPool();
  const service = new ApprovalChannelWebhookService({}, pool);
  const server = createControlServer({}, { authenticate: async () => { throw new Error("unexpected control auth"); } }, undefined, undefined, undefined, undefined, undefined, undefined, service);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  const response = await fetch(`http://127.0.0.1:${address.port}/v1/integrations/teams/approval`, { method: "POST", body: "{}" });
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "TEAMS_REVIEW_NOT_CONFIGURED" });
});

test("authenticated console reviewer can retrieve only a non-authoritative browser handoff", async (t) => {
  const { pool } = testPool();
  const service = new ApprovalChannelWebhookService({ slack: { signingSecret, actionSecret } }, pool);
  const server = createControlServer({}, { authenticate: async () => ({ tenantId: "tenant-a", principalId: "reviewer-a", roles: new Set(["console_reader"]) }) }, undefined, undefined, undefined, undefined, undefined, undefined, service);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  const response = await fetch(`http://127.0.0.1:${address.port}/v1/approvals/channel-handoffs/event-1`);
  const value = await response.json();
  assert.equal(response.status, 200);
  assert.deepEqual([value.action_id, value.disposition, value.requires_browser_step_up, value.approval_authority], ["act-1", "APPROVED", true, "NONE"]);
  assert.equal("tenant_id" in value, false, "tenant is derived from authenticated server context");
});

test("channel handoff retrieval rejects non-console role and never accepts tenant selectors", async (t) => {
  const { pool } = testPool();
  const service = new ApprovalChannelWebhookService({ slack: { signingSecret, actionSecret } }, pool);
  const server = createControlServer({}, { authenticate: async () => ({ tenantId: "tenant-a", principalId: "reviewer-a", roles: new Set(["privacy_admin"]) }) }, undefined, undefined, undefined, undefined, undefined, undefined, service);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  const forbidden = await fetch(`http://127.0.0.1:${address.port}/v1/approvals/channel-handoffs/event-1`);
  assert.equal(forbidden.status, 403);
  const selector = await fetch(`http://127.0.0.1:${address.port}/v1/approvals/channel-handoffs/event-1?tenant_id=tenant-b`);
  assert.equal(selector.status, 400);
});

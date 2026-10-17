import test from "node:test";
import assert from "node:assert/strict";
import { SlackReviewDelivery } from "../dist/slack-review-delivery.js";
const config = {
  tenantId: "tenant-a",
  teamId: "T123",
  channelId: "C123",
  botId: "B123",
  botToken: Buffer.from("xoxb-synthetic-private-token"),
  actionSecret: Buffer.alloc(32, 3),
  consoleURL: "https://console.example.invalid/console",
};
const claims = {
  schema_version: "1.0",
  provider: "slack",
  installation_id: "T123",
  tenant_id: "tenant-a",
  action_id: "action-1",
  action_digest: `sha256:${"a".repeat(64)}`,
  decision_context_digest: `sha256:${"b".repeat(64)}`,
  disposition: "APPROVED",
  expires_at: 1100,
  nonce: "n".repeat(40),
};
function fixture(options = {}) {
  const calls = [];
  const transport = async (url, init) => {
    calls.push({ url, init });
    assert.equal(init.method, "POST");
    assert.equal(init.redirect, "error");
    assert(init.signal instanceof AbortSignal);
    if (url.endsWith("/auth.test"))
      return Response.json(
        options.identity ?? { ok: true, team_id: "T123", bot_id: "B123" },
      );
    if (options.throw) throw new Error("private upstream credential detail");
    return new Response(
      options.raw ??
        JSON.stringify(
          options.message ?? { ok: true, channel: "C123", ts: "1000.123" },
        ),
      { status: options.status ?? 200 },
    );
  };
  return {
    delivery: new SlackReviewDelivery(config, transport, () => 1000),
    calls,
  };
}
test("Slack fixed installed bot/channel sends current exact review context without authority", async () => {
  const { delivery, calls } = fixture();
  try {
    const result = await delivery.send(claims);
    assert.equal(result.status, "SENT");
    assert.equal(result.approvalAuthority, "NONE");
    assert.deepEqual(
      calls.map((call) => call.url),
      [
        "https://slack.com/api/auth.test",
        "https://slack.com/api/chat.postMessage",
      ],
    );
    const body = JSON.parse(calls[1].init.body);
    assert.equal(body.channel, "C123");
    assert.equal(body.unfurl_links, false);
    assert.equal(body.blocks[1].elements[0].action_id, "veraxiv_review");
    assert.equal(body.blocks[1].elements[1].url, config.consoleURL+"?mode=live&action=action-1&workspace=tenant-a");
    assert.equal(
      JSON.stringify(delivery).includes("synthetic-private-token"),
      false,
    );
  } finally {
    delivery.dispose();
  }
});
test("Slack wrong tenant installation expiry and injected claim selectors fail before HTTP", async () => {
  const { delivery, calls } = fixture();
  try {
    for (const fields of [
      { tenant_id: "tenant-b" },
      { installation_id: "T999" },
      { expires_at: 1000 },
      { expires_at: 1301 },
      { channel: "C999" },
    ])
      await assert.rejects(delivery.send({ ...claims, ...fields }));
    assert.equal(calls.length, 0);
  } finally {
    delivery.dispose();
  }
});
test("Slack credential team/bot mismatch and auth outage cannot post a message", async () => {
  for (const identity of [
    { ok: false },
    { ok: true, team_id: "T999", bot_id: "B123" },
    { ok: true, team_id: "T123", bot_id: "B999" },
  ]) {
    const { delivery, calls } = fixture({ identity });
    try {
      assert.equal((await delivery.send(claims)).status, "REJECTED");
      assert.equal(calls.length, 1);
    } finally {
      delivery.dispose();
    }
  }
});
test("Slack uncertain response loss server failure and target substitution are not retried", async () => {
  for (const options of [
    { throw: true },
    { status: 500 },
    { message: { ok: true, channel: "C999", ts: "1000.1" } },
    { raw: '{"ok":true,"ok":false}' },
  ]) {
    const { delivery, calls } = fixture(options);
    try {
      assert.equal((await delivery.send(claims)).status, "OUTCOME_UNKNOWN");
      assert.equal(calls.length, 2);
    } finally {
      delivery.dispose();
    }
  }
});
test("Slack explicit rejected delivery is not presented as sent and leaks no provider error", async () => {
  const { delivery } = fixture({
    message: { ok: false, error: "sensitive-provider-detail" },
  });
  try {
    assert.deepEqual(await delivery.send(claims), {
      status: "REJECTED",
      approvalAuthority: "NONE",
    });
  } finally {
    delivery.dispose();
  }
});
test("Slack configuration forbids caller destinations and disposed transport refuses dispatch", async () => {
  assert.throws(
    () =>
      new SlackReviewDelivery({
        ...config,
        consoleURL: "http://unsafe.example.invalid",
      }),
  );
  assert.throws(
    () => new SlackReviewDelivery({ ...config, channelId: "other-channel" }),
  );
  const { delivery, calls } = fixture();
  delivery.dispose();
  await assert.rejects(delivery.send(claims));
  assert.equal(calls.length, 0);
});

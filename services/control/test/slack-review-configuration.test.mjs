import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, writeFileSync, chmodSync, symlinkSync, linkSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadSlackReviewDelivery } from "../dist/slack-review-configuration.js";

const pin = { tenantId: "tenant-a", teamId: "T123", channelId: "C123", botId: "B123", consoleURL: "https://console.example.invalid/console" };
const claims = { schema_version: "1.0", provider: "slack", installation_id: "T123", tenant_id: "tenant-a", action_id: "action-1", action_digest: `sha256:${"a".repeat(64)}`, decision_context_digest: `sha256:${"b".repeat(64)}`, disposition: "APPROVED", expires_at: 1100, nonce: "n".repeat(40) };
function fixture() {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), "vrx-slack-profile-")));
  chmodSync(directory, 0o700);
  const path = join(directory, "profile.json");
  const token = join(directory, "token");
  const secret = join(directory, "secret");
  const profile = { schema_version: "1.0", tenant_id: pin.tenantId, team_id: pin.teamId, channel_id: pin.channelId, bot_id: pin.botId, console_url: pin.consoleURL, bot_token_file: token, action_secret_file: secret };
  writeFileSync(token, "xoxb-synthetic-private-token", { mode: 0o600 });
  writeFileSync(secret, Buffer.alloc(32, 7), { mode: 0o600 });
  const save = () => writeFileSync(path, JSON.stringify(profile), { mode: 0o600 });
  save();
  const calls = [];
  const transport = async (url, options) => {
    calls.push({ url, options });
    return Response.json(url.endsWith("auth.test") ? { ok: true, team_id: pin.teamId, bot_id: pin.botId } : { ok: true, channel: pin.channelId, ts: "1000.123" });
  };
  return { directory, path, token, secret, profile, save, calls, transport, load: () => loadSlackReviewDelivery(path, pin, transport, () => 1000), close: () => rmSync(directory, { recursive: true, force: true }) };
}
const unavailable = { message: "SLACK_PRIVATE_CONFIGURATION_UNAVAILABLE" };

test("private installation loads pinned credentials and sends only to fixed bot/channel", async () => {
  const f = fixture(); let sender;
  try {
    sender = f.load();
    assert.equal((await sender.send(claims)).status, "SENT");
    assert.equal(f.calls.length, 2);
    assert.equal(JSON.parse(f.calls[1].options.body).channel, pin.channelId);
    assert.equal(f.calls[1].options.headers.Authorization, "Bearer xoxb-synthetic-private-token");
    sender.dispose();
    await assert.rejects(sender.send(claims), /SLACK_DELIVERY_UNAVAILABLE/);
    assert.equal(f.calls.length, 2);
  } finally { sender?.dispose(); f.close(); }
});

test("profile cannot substitute tenant, workspace, channel, bot or console pins", () => {
  const f = fixture();
  try {
    for (const key of ["tenant_id", "team_id", "channel_id", "bot_id", "console_url"]) {
      const original = f.profile[key]; f.profile[key] = `${original}-other`; f.save();
      assert.throws(f.load, unavailable); f.profile[key] = original;
    }
    assert.equal(f.calls.length, 0);
  } finally { f.close(); }
});

test("private files and directory refuse public permissions", () => {
  const f = fixture();
  try {
    for (const path of [f.path, f.token, f.secret]) {
      chmodSync(path, 0o644); assert.throws(f.load, unavailable); chmodSync(path, 0o600);
    }
    chmodSync(f.directory, 0o755); assert.throws(f.load, unavailable);
    assert.equal(f.calls.length, 0);
  } finally { f.close(); }
});

test("symlink and hardlink credential substitutions are refused", () => {
  const f = fixture();
  try {
    const symbolic = join(f.directory, "symbolic"); symlinkSync(f.token, symbolic);
    f.profile.bot_token_file = symbolic; f.save(); assert.throws(f.load, unavailable);
    f.profile.bot_token_file = f.token; f.save();
    linkSync(f.token, join(f.directory, "hardlink")); assert.throws(f.load, unavailable);
    assert.equal(f.calls.length, 0);
  } finally { f.close(); }
});

test("duplicate keys, extra secrets and oversized or invalid credentials never reach transport", () => {
  const f = fixture();
  try {
    writeFileSync(f.path, JSON.stringify(f.profile).replace('"schema_version":"1.0"', '"schema_version":"1.0","schema_version":"1.0"'));
    assert.throws(f.load, unavailable); f.save();
    f.profile.inline_token = "must-not-be-accepted"; f.save(); assert.throws(f.load, unavailable); delete f.profile.inline_token; f.save();
    writeFileSync(f.token, Buffer.alloc(513, 65)); assert.throws(f.load, unavailable);
    writeFileSync(f.token, "xoxb-synthetic-private-token");
    writeFileSync(f.secret, Buffer.alloc(31)); assert.throws(f.load, unavailable);
    writeFileSync(f.secret, Buffer.alloc(32));
    writeFileSync(f.token, Buffer.from([0xff])); assert.throws(f.load, unavailable);
    assert.equal(f.calls.length, 0);
  } finally { f.close(); }
});

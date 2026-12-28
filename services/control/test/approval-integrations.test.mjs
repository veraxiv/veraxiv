import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync } from "node:crypto";
import { SignJWT } from "jose";
import {
  acceptGitHubReview, acceptSlackReview, acceptTeamsReview,
  buildSlackApprovalCard, buildTeamsApprovalCard,
  RemoteTeamsEndorsedKeyResolver, signReviewActionToken,
} from "../dist/approval-integrations.js";

const now = Date.parse("2026-10-08T00:00:00.000Z");
const actionSecret = Buffer.alloc(32, 7);
const slackSecret = Buffer.alloc(32, 8);
const githubSecret = Buffer.alloc(32, 9);
const digest = (n) => `sha256:${String(n).repeat(64)}`;
const nonce = (n) => `${String(n).repeat(40)}`;
const claims = (provider = "slack", installation = "team-1", n = "a") => ({
  schema_version: "1.0", provider, installation_id: installation, tenant_id: "tenant-a", action_id: "act-1",
  action_digest: digest("a"), decision_context_digest: digest("b"), disposition: "APPROVED",
  expires_at: Math.floor(now / 1000) + 180, nonce: nonce(n),
});
const reviewer = (tenantId = "tenant-a", principalId = "reviewer-a") => ({ tenantId, principalId, roles: ["release-manager"], active: true });

class TestReviewStore {
  events = new Set();
  nonces = new Set();
  rows = [];
  async record(handoff, n) {
    const key = `${handoff.provider}:${handoff.installationId}:${handoff.providerEventId}`;
    if (this.events.has(key) || this.nonces.has(n)) return false;
    this.events.add(key); this.nonces.add(n); this.rows.push(handoff); return true;
  }
}

const identityResolver = (resolve = async () => reviewer()) => ({ resolve });
function slackRequest(token, { timestamp = String(Math.floor(now / 1000)), actionTs = "1720000000.1234", team = "team-1", user = "U123" } = {}) {
  const payload = { type: "block_actions", team: { id: team }, user: { id: user }, actions: [{ action_id: "veraxiv_review", action_ts: actionTs, value: token }] };
  const raw = Buffer.from(new URLSearchParams({ payload: JSON.stringify(payload) }).toString());
  const signature = "v0=" + createHmac("sha256", slackSecret).update(Buffer.concat([Buffer.from(`v0:${timestamp}:`), raw])).digest("hex");
  return { raw, headers: { "x-slack-request-timestamp": timestamp, "x-slack-signature": signature } };
}

test("Slack callback authenticates raw bytes and produces only exact-digest step-up handoff", async () => {
  const store = new TestReviewStore();
  const token = signReviewActionToken(actionSecret, claims());
  const request = slackRequest(token);
  const result = await acceptSlackReview(request.raw, request.headers, { signingSecret: slackSecret, actionSecret, now: () => now }, identityResolver(), store);
  assert.deepEqual([result.provider, result.tenantId, result.reviewerPrincipalId, result.actionDigest, result.disposition], ["slack", "tenant-a", "reviewer-a", digest("a"), "APPROVED"]);
  assert.equal(result.decisionContextDigest, digest("b"));
  assert.equal(result.requiresBrowserStepUp, true);
  assert.equal(result.approvalAuthority, "NONE");
  assert.equal(store.rows.length, 1);
});

test("Slack rejects forged, stale, wrong-team, wrong-tenant, and unauthorized reviewer events", async () => {
  const token = signReviewActionToken(actionSecret, claims());
  const valid = slackRequest(token);
  const forged = { ...valid, headers: { ...valid.headers, "x-slack-signature": `v0=${"0".repeat(64)}` } };
  await assert.rejects(acceptSlackReview(forged.raw, forged.headers, { signingSecret: slackSecret, actionSecret, now: () => now }, identityResolver(), new TestReviewStore()), /SLACK_SIGNATURE_INVALID/);
  const stale = slackRequest(token, { timestamp: String(Math.floor(now / 1000) - 301) });
  await assert.rejects(acceptSlackReview(stale.raw, stale.headers, { signingSecret: slackSecret, actionSecret, now: () => now }, identityResolver(), new TestReviewStore()), /SLACK_REPLAY_WINDOW_EXCEEDED/);
  const wrongTeam = slackRequest(token, { team: "other-team" });
  await assert.rejects(acceptSlackReview(wrongTeam.raw, wrongTeam.headers, { signingSecret: slackSecret, actionSecret, now: () => now }, identityResolver(), new TestReviewStore()), /REVIEW_TARGET_MISMATCH/);
  const wrongIdentity = slackRequest(token);
  await assert.rejects(acceptSlackReview(wrongIdentity.raw, wrongIdentity.headers, { signingSecret: slackSecret, actionSecret, now: () => now }, identityResolver(async () => reviewer("tenant-b")), new TestReviewStore()), /REVIEWER_NOT_AUTHORIZED/);
  const unprivileged = slackRequest(token);
  await assert.rejects(acceptSlackReview(unprivileged.raw, unprivileged.headers, { signingSecret: slackSecret, actionSecret, now: () => now }, identityResolver(async () => ({ ...reviewer(), roles: ["console_reader"] })), new TestReviewStore()), /REVIEWER_NOT_AUTHORIZED/);
});

test("Slack delivery and signed action nonce are both one use", async () => {
  const store = new TestReviewStore();
  const token = signReviewActionToken(actionSecret, claims("slack", "team-1", "c"));
  const req = slackRequest(token);
  const config = { signingSecret: slackSecret, actionSecret, now: () => now };
  await acceptSlackReview(req.raw, req.headers, config, identityResolver(), store);
  await assert.rejects(acceptSlackReview(req.raw, req.headers, config, identityResolver(), store), /REVIEW_EVENT_REPLAYED/);
});

function githubRequest(payload, delivery = "11111111-1111-4111-8111-111111111111") {
  const raw = Buffer.from(JSON.stringify(payload));
  const signature = "sha256=" + createHmac("sha256", githubSecret).update(raw).digest("hex");
  return { raw, headers: { "x-github-event": "pull_request_review", "x-github-delivery": delivery, "x-hub-signature-256": signature } };
}

const githubPayload = (commit = "a".repeat(40), state = "approved") => ({
  action: "submitted", installation: { id: 101 }, repository: { full_name: "veraxiv/api" },
  pull_request: { number: 7 }, sender: { id: 202 }, review: { state, commit_id: commit },
});

test("GitHub review webhook is HMAC-authenticated and bound to exact persisted PR head", async () => {
  const store = new TestReviewStore();
  const binding = {
    resolve: async () => ({ schema_version: "1.0", installation_id: "101", tenant_id: "tenant-a", action_id: "act-1",
      action_digest: digest("c"), decision_context_digest: digest("d"), expected_head_sha: "a".repeat(40),
      expires_at: Math.floor(now / 1000) + 120, nonce: nonce("e") }),
  };
  const req = githubRequest(githubPayload());
  const handoff = await acceptGitHubReview(req.raw, req.headers, githubSecret, binding, identityResolver(), store, now);
  assert.deepEqual([handoff.provider, handoff.actionDigest, handoff.disposition, handoff.approvalAuthority], ["github", digest("c"), "APPROVED", "NONE"]);
});

test("GitHub rejects signature, head substitution, comments, wrong principal and replay", async () => {
  const store = new TestReviewStore();
  const binding = { resolve: async () => ({ schema_version: "1.0", installation_id: "101", tenant_id: "tenant-a", action_id: "act-1",
    action_digest: digest("c"), decision_context_digest: digest("d"), expected_head_sha: "a".repeat(40),
    expires_at: Math.floor(now / 1000) + 120, nonce: nonce("f") }) };
  const req = githubRequest(githubPayload());
  await assert.rejects(acceptGitHubReview(req.raw, { ...req.headers, "x-hub-signature-256": `sha256=${"0".repeat(64)}` }, githubSecret, binding, identityResolver(), store, now), /GITHUB_SIGNATURE_INVALID/);
  const mismatch = githubRequest(githubPayload("b".repeat(40)));
  await assert.rejects(acceptGitHubReview(mismatch.raw, mismatch.headers, githubSecret, binding, identityResolver(), store, now), /GITHUB_HEAD_MISMATCH/);
  const comment = githubRequest(githubPayload("a".repeat(40), "commented"));
  await assert.rejects(acceptGitHubReview(comment.raw, comment.headers, githubSecret, binding, identityResolver(), store, now), /GITHUB_REVIEW_STATE_INVALID/);
  await assert.rejects(acceptGitHubReview(req.raw, req.headers, githubSecret, binding, identityResolver(async () => reviewer("tenant-b")), store, now), /REVIEWER_NOT_AUTHORIZED/);
  await acceptGitHubReview(req.raw, req.headers, githubSecret, binding, identityResolver(), store, now);
  await assert.rejects(acceptGitHubReview(req.raw, req.headers, githubSecret, binding, identityResolver(), store, now), /REVIEW_EVENT_REPLAYED/);
});

async function teamsRequest(token, privateKey, serviceUrl = "https://smba.trafficmanager.net/amer/") {
  const bearer = await new SignJWT({ serviceUrl }).setProtectedHeader({ alg: "RS256", kid: "teams-key", typ: "JWT" })
    .setIssuer("https://api.botframework.com").setAudience("bot-app").setIssuedAt(Math.floor(now / 1000))
    .setNotBefore(Math.floor(now / 1000) - 1).setExpirationTime(Math.floor(now / 1000) + 180).sign(privateKey);
  const raw = Buffer.from(JSON.stringify({
    type: "invoke", name: "adaptiveCard/action", id: "activity-1", channelId: "msteams", serviceUrl,
    from: { id: "29:reviewer" }, channelData: { tenant: { id: "teams-tenant" } },
    value: { action: { type: "Action.Execute", verb: "veraxivReview", data: { veraxiv_review_token: token } } },
  }));
  return { raw, authorization: `Bearer ${bearer}` };
}

test("Teams Bot Connector authentication checks issuer, audience, signed service URL and action binding", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const token = signReviewActionToken(actionSecret, claims("teams", "teams-tenant", "g"));
  const req = await teamsRequest(token, privateKey);
  const store = new TestReviewStore();
  const keys = { resolve: async (kid, channel) => { assert.equal(kid, "teams-key"); assert.equal(channel, "msteams"); return publicKey; } };
  const handoff = await acceptTeamsReview(req.raw, req.authorization, { appId: "bot-app", keys, now: () => now }, actionSecret, identityResolver(), store);
  assert.deepEqual([handoff.provider, handoff.actionDigest, handoff.requiresBrowserStepUp, handoff.approvalAuthority], ["teams", digest("a"), true, "NONE"]);
  const bad = await teamsRequest(token, privateKey, "https://attacker.example/");
  await assert.rejects(acceptTeamsReview(bad.raw, req.authorization, { appId: "bot-app", keys, now: () => now }, actionSecret, identityResolver(), new TestReviewStore()), /TEAMS_AUTHENTICATION_FAILED/);
  await assert.rejects(acceptTeamsReview(req.raw, req.authorization, { appId: "wrong-app", keys, now: () => now }, actionSecret, identityResolver(), new TestReviewStore()), /TEAMS_AUTHENTICATION_FAILED/);
});

test("Teams rejects unendorsed channel keys and notification cards contain no action secrets", async () => {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const keys = new RemoteTeamsEndorsedKeyResolver(async () => new Response(JSON.stringify({ keys: [{ ...jwk, kid: "k1", endorsements: ["not-msteams"] }] }), { status: 200 }), () => now);
  await assert.rejects(keys.resolve("k1", "msteams"), /TEAMS_CHANNEL_UNTRUSTED/);
  const secretMarker = "secret-marker-do-not-send";
  const slack = buildSlackApprovalCard({ actionId: "act-1", actionDigest: digest("1"), consoleURL: "https://console.example.test/console", reviewToken: signReviewActionToken(actionSecret, claims()) });
  const teams = buildTeamsApprovalCard({ actionId: "act-1", actionDigest: digest("1"), consoleURL: "https://console.example.test/console", reviewToken: signReviewActionToken(actionSecret, claims("teams", "teams-tenant")) });
  const rendered = JSON.stringify([slack, teams]);
  assert.doesNotMatch(rendered, /secret-marker|bearer|response_url|client_secret/i);
  assert.match(rendered, /action_digest|Action digest/);
  assert.throws(() => buildTeamsApprovalCard({ actionId: "act-1", actionDigest: digest("1"), consoleURL: "javascript:alert(1)", reviewToken: "x" }), /APPROVAL_NOTIFICATION_INVALID/);
});

test("signed Slack duplicate selector JSON is rejected before resolving a reviewer", async () => {
  const token = signReviewActionToken(actionSecret, claims());
  const json = `{"type":"block_actions","team":{"id":"other-team","id":"team-1"},"user":{"id":"U123"},"actions":[{"action_id":"veraxiv_review","action_ts":"1720000000.1","value":${JSON.stringify(token)}}]}`;
  const raw = Buffer.from(new URLSearchParams({payload:json}).toString());
  const timestamp = String(now / 1000);
  const signature = 'v0=' + createHmac('sha256',slackSecret).update(Buffer.concat([Buffer.from(`v0:${timestamp}:`),raw])).digest('hex');
  let resolutions=0;
  await assert.rejects(acceptSlackReview(raw,{'x-slack-request-timestamp':timestamp,'x-slack-signature':signature},{signingSecret:slackSecret,actionSecret,now:()=>now},identityResolver(async()=>{resolutions++;return reviewer();}),new TestReviewStore()),/SLACK_PAYLOAD_INVALID/);
  assert.equal(resolutions,0);
});
test("signed Slack malformed UTF-8 and invalid percent encoding do not normalize into identities", async () => {
  for(const raw of [Buffer.from('payload=%FF'),Buffer.from('payload=%Q1'),Buffer.concat([Buffer.from('payload='),Buffer.from([0xff])]),Buffer.from('payload={}&payload={}')]){
    const timestamp=String(now/1000);
    const signature='v0='+createHmac('sha256',slackSecret).update(Buffer.concat([Buffer.from(`v0:${timestamp}:`),raw])).digest('hex');
    await assert.rejects(acceptSlackReview(raw,{'x-slack-request-timestamp':timestamp,'x-slack-signature':signature},{signingSecret:slackSecret,actionSecret,now:()=>now},identityResolver(),new TestReviewStore()),/SLACK_PAYLOAD_INVALID/);
  }
});
test("GitHub signed duplicate JSON cannot select one of two PR review identities",async()=>{
 const raw=Buffer.from('{"action":"submitted","action":"dismissed"}');
 const signature='sha256='+createHmac('sha256',githubSecret).update(raw).digest('hex');
 await assert.rejects(acceptGitHubReview(raw,{'x-hub-signature-256':signature,'x-github-event':'pull_request_review','x-github-delivery':'00000000-0000-0000-0000-000000000001'},githubSecret,{resolve:async()=>{throw Error('unexpected binding lookup');}},identityResolver(),new TestReviewStore()),/PROVIDER_BODY_INVALID/);
});
test("review token signing rejects coerced numeric tenant and action identifiers",()=>{
 for(const fields of [{tenant_id:123},{action_id:123},{nonce:123}])assert.throws(()=>signReviewActionToken(actionSecret,{...claims(),...fields}),/REVIEW_TOKEN_CONFIGURATION_INVALID/);
});

import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { verifyPolicyDecision } from "../dist/decision-verification.js";

const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value && typeof value === "object" ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`
    : JSON.stringify(value);
const digest = (value) => `sha256:${createHash("sha256").update(canonical(value)).digest("hex")}`;
const originalEnv = { verifier: process.env.VERAXIV_DECISION_VERIFY_BIN, trust: process.env.VERAXIV_DECISION_TRUST_CONFIG };
const verifier = process.env.VERAXIV_TEST_CRYPTO_VERIFY_BIN;

function configured(t) {
  const directory = mkdtempSync(join(tmpdir(), "veraxiv-decision-verification-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const seed = Buffer.from([...Array(32)].map((_, index) => index + 51));
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
  const key = { tenant_id: "tenant-a", issuer: "issuer-a", kind: "policy-decision", key_id: "decision-key", algorithm: "Ed25519", public_key: publicKey,
    not_before: "2026-10-06T00:00:00.000Z", not_after: "2027-10-08T00:00:00.000Z", retired_at: null, invalid_from: null, entire_history_invalid: false };
  const trustPath = join(directory, "trust.json");
  writeFileSync(trustPath, JSON.stringify({ expected_kind: "policy-decision", trusted_tenant: "tenant-a", p256_enabled: false, keys: [key] }), { mode: 0o600, flag: "wx" });
  const payload = { schema_version: "1.0", kind: "policy-decision", tenant_id: "tenant-a", issuer: "issuer-a", key_id: "decision-key", algorithm: "Ed25519", issued_at: "2026-10-07T00:00:00.000Z",
    decision_id: "decision-a", action_id: "action-a", action_digest: `sha256:${"a".repeat(64)}`, activation_generation: 1, delegation_generation: 0,
    delegation_state_digest: `sha256:${"b".repeat(64)}`, evidence_root: `sha256:${"c".repeat(64)}`, expires_at: "2026-10-08T00:00:00.000Z",
    matched_rules: [], nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", outcome: "ALLOW", policy_bundle_digest: `sha256:${"d".repeat(64)}`,
    principal_id: "principal-a", reason_codes: [], required_obligations: [], risk_tier: "R2", signal_refs: [] };
  const signature = sign(null, Buffer.concat([Buffer.from("veraxiv:policy-decision:v1\0"), Buffer.from(canonical(payload))]), privateKey).toString("base64url");
  const envelope = { payload, signature };
  const priorVerifier = process.env.VERAXIV_DECISION_VERIFY_BIN;
  const priorTrust = process.env.VERAXIV_DECISION_TRUST_CONFIG;
  process.env.VERAXIV_DECISION_VERIFY_BIN = verifier ?? "/missing/verifier";
  process.env.VERAXIV_DECISION_TRUST_CONFIG = trustPath;
  t.after(() => {
    if (priorVerifier === undefined) delete process.env.VERAXIV_DECISION_VERIFY_BIN; else process.env.VERAXIV_DECISION_VERIFY_BIN = priorVerifier;
    if (priorTrust === undefined) delete process.env.VERAXIV_DECISION_TRUST_CONFIG; else process.env.VERAXIV_DECISION_TRUST_CONFIG = priorTrust;
    if (originalEnv.verifier !== undefined) process.env.VERAXIV_DECISION_VERIFY_BIN = originalEnv.verifier;
    if (originalEnv.trust !== undefined) process.env.VERAXIV_DECISION_TRUST_CONFIG = originalEnv.trust;
  });
  return { envelope, trustPath, payload };
}

test("signed policy decision verification stays unconfigured without explicit verifier and trust", () => {
  delete process.env.VERAXIV_DECISION_VERIFY_BIN;
  delete process.env.VERAXIV_DECISION_TRUST_CONFIG;
  try { assert.equal(verifyPolicyDecision("tenant-a", {}, `sha256:${"a".repeat(64)}`).status, "NOT_CONFIGURED"); }
  finally {
    if (originalEnv.verifier !== undefined) process.env.VERAXIV_DECISION_VERIFY_BIN = originalEnv.verifier;
    if (originalEnv.trust !== undefined) process.env.VERAXIV_DECISION_TRUST_CONFIG = originalEnv.trust;
  }
});

test("signed policy decision validates the exact canonical digest before verification", (t) => {
  const { envelope } = configured(t);
  assert.equal(verifyPolicyDecision("tenant-a", envelope, `sha256:${"b".repeat(64)}`).status, "INVALID");
});

test("signed policy decision refuses a caller-supplied tenant mismatch", (t) => {
  const { envelope } = configured(t);
  assert.equal(verifyPolicyDecision("tenant-b", envelope, digest(envelope)).status, "INVALID");
});

test("signed policy decision rejects a trust file with the wrong authority kind", (t) => {
  const { envelope, trustPath } = configured(t);
  writeFileSync(trustPath, JSON.stringify({ expected_kind: "execution-receipt", trusted_tenant: "tenant-a", p256_enabled: false, keys: [{ tenant_id: "tenant-a", kind: "policy-decision", issuer: "issuer-a", key_id: "decision-key", public_key: "AA" }] }), { mode: 0o600 });
  assert.equal(verifyPolicyDecision("tenant-a", envelope, digest(envelope)).status, "NOT_CONFIGURED");
});

test("valid signed policy decisions pass the Rust verifier and corrupted signatures fail", (t) => {
  const { envelope } = configured(t);
  if (!verifier) {
    assert.equal(verifyPolicyDecision("tenant-a", envelope, digest(envelope)).status, "UNAVAILABLE");
    return;
  }
  assert.equal(verifyPolicyDecision("tenant-a", envelope, digest(envelope)).status, "VERIFIED");
  const corrupted = { ...envelope, signature: Buffer.alloc(64, 9).toString("base64url") };
  assert.equal(verifyPolicyDecision("tenant-a", corrupted, digest(corrupted)).status, "INVALID");
});

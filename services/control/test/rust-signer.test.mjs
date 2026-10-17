import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { RustLocalPolicySigner } from "../dist/policy-lifecycle.js";

const signerBin = process.env.VERAXIV_CONTROL_SIGNER_BIN;
const verifierBin = process.env.VERAXIV_CRYPTO_VERIFY_BIN;
assert.ok(signerBin && verifierBin, "S15 acceptance must configure the compiled Rust signer and verifier binaries");
const dir = mkdtempSync(join(tmpdir(), "veraxiv-s15-signer-"));
const now = "2026-10-07T00:00:00.000Z";
const notBefore = "2026-10-06T00:00:00.000Z";
const notAfter = "2027-10-07T00:00:00.000Z";
const seeds = {
  bundle: Buffer.from([...Array(32)].map((_, i) => 41 + i)),
  activation: Buffer.from([...Array(32)].map((_, i) => 91 + i)),
};
function keyFor(seed) {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const publicDer = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  return { publicKey: Buffer.from(publicDer).subarray(-32), seed: seed.toString("base64url") };
}
const keys = { bundle: keyFor(seeds.bundle), activation: keyFor(seeds.activation) };
const config = join(dir, "signer.json");
const signerConfig = {
  tenant_id: "tenant-a", issuer: "issuer-a",
  bundle_key_id: "bundle-key", bundle_seed: keys.bundle.seed,
  activation_key_id: "activation-key", activation_seed: keys.activation.seed,
  not_before: notBefore, not_after: notAfter,
};
writeFileSync(config, JSON.stringify(signerConfig), { mode: 0o600, flag: "wx" });
const signer = new RustLocalPolicySigner(signerBin, config);
const verifyConfig = (kind) => {
  const activation = kind === "policy-activation";
  const key = keys[activation ? "activation" : "bundle"];
  const cfg = {
    expected_kind: kind, trusted_tenant: "tenant-a", p256_enabled: false,
    keys: [{
      tenant_id: "tenant-a", issuer: "issuer-a", kind,
      key_id: activation ? "activation-key" : "bundle-key", algorithm: "Ed25519",
      public_key: key.publicKey.toString("base64url"), not_before: notBefore, not_after: notAfter,
      retired_at: null, invalid_from: null, entire_history_invalid: false,
    }],
  };
  const path = join(dir, `${kind}.json`);
  writeFileSync(path, JSON.stringify(cfg), { mode: 0o600, flag: "w" });
  return path;
};
const bundlePayload = {
  schema_version: "1.0", tenant_id: "tenant-a", kind: "policy-bundle", issuer: "issuer-a",
  algorithm: "Ed25519", key_id: "bundle-key", issued_at: now, bundle_id: "foundation", bundle_version: 1,
  engine: "OPA", engine_version: "1.12.2", language_version: "v1", schema_versions: ["1.0"],
  rules: [{ path: "veraxiv.rego", content_digest: `sha256:${createHash("sha256").update("package veraxiv\n").digest("hex")}` }],
  required_facts: [], required_signals: [], required_approvals: [],
  budgets: { allowed_clock_skew_ms: 1000, approval_ttl_ms: 60000, convergence_deadline_ms: 10000, decision_ttl_ms: 5000, evidence_ttl_ms: 60000, max_attempts: 3, provider_deadline_ms: 1000, signal_ttl_ms: 60000 },
};
const activationPayload = {
  schema_version: "1.0", tenant_id: "tenant-a", kind: "policy-activation", issuer: "issuer-a",
  algorithm: "Ed25519", key_id: "activation-key", issued_at: now, activation_id: "act-1",
  bundle_digest: `sha256:${"a".repeat(64)}`, generation: 1, actor_principal_id: "publisher-a",
  review_evidence: [{ id: "review-1", digest: `sha256:${"b".repeat(64)}` }],
};

function verify(kind, envelope) {
  return spawnSync(verifierBin, [verifyConfig(kind)], {
    input: Buffer.from(JSON.stringify(envelope)), encoding: "buffer", timeout: 5000, maxBuffer: 1_048_576,
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: "C", LC_ALL: "C" },
  });
}

test("Rust LocalSigner produces catalog-validated, independently verifiable bundle envelope", async () => {
  const envelope = await signer.sign("policy-bundle", bundlePayload);
  const parsed = JSON.parse(Buffer.from(envelope.bytes).toString("utf8"));
  assert.equal(parsed.payload.kind, "policy-bundle");
  assert.equal(parsed.payload.key_id, "bundle-key");
  assert.equal(envelope.digest, `sha256:${createHash("sha256").update(envelope.bytes).digest("hex")}`);
  assert.equal(verify("policy-bundle", parsed).status, 0);
});

test("bundle and activation use independent key IDs and the strict activation schema", async () => {
  const bundle = JSON.parse(Buffer.from((await signer.sign("policy-bundle", bundlePayload)).bytes).toString("utf8"));
  const activation = JSON.parse(Buffer.from((await signer.sign("policy-activation", activationPayload)).bytes).toString("utf8"));
  assert.notEqual(bundle.signature, activation.signature);
  assert.equal(activation.payload.key_id, "activation-key");
  assert.equal(verify("policy-activation", activation).status, 0);
});

test("Rust signer rejects tenant/key-domain mismatch and non-catalog payloads", async () => {
  await assert.rejects(signer.sign("policy-bundle", { ...bundlePayload, tenant_id: "tenant-b" }), /SIGNING_REJECTED/);
  await assert.rejects(signer.sign("policy-bundle", { ...bundlePayload, kind: "policy-activation" }), /SIGNER_KIND_MISMATCH/);
  await assert.rejects(signer.sign("policy-bundle", { ...bundlePayload, surprise: true }), /SIGNING_REJECTED/);
  writeFileSync(config, JSON.stringify({ ...signerConfig, activation_seed: signerConfig.bundle_seed }), { mode: 0o600 });
  try { await assert.rejects(signer.sign("policy-bundle", bundlePayload), /SIGNING_REJECTED/); }
  finally { writeFileSync(config, JSON.stringify(signerConfig), { mode: 0o600 }); }
});

test("independent verifier rejects payload mutation and signer rejects group-readable key files", async () => {
  const signed = JSON.parse(Buffer.from((await signer.sign("policy-bundle", bundlePayload)).bytes).toString("utf8"));
  const tampered = { ...signed, payload: { ...signed.payload, bundle_version: 2 } };
  assert.notEqual(verify("policy-bundle", tampered).status, 0);
  chmodSync(config, 0o644);
  try {
    await assert.rejects(signer.sign("policy-bundle", bundlePayload), /SIGNING_REJECTED/);
  } finally { chmodSync(config, 0o600); }
});

test.after(() => rmSync(dir, { recursive: true, force: true }));

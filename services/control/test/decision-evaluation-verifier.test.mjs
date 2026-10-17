import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, chmod, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { RustDecisionEvaluationVerifier } from "../dist/decision-evaluation-verifier.js";

test("Control verifier accepts only Rust-verified signed payloads under owner-only tenant trust config", async (t) => {
  const signer = process.env.T18_SIGNER_BIN;
  const signerConfig = process.env.T18_SIGNER_CONFIG;
  const verifierBin = process.env.T18_VERIFIER_BIN;
  const trustConfig = process.env.T18_VERIFIER_CONFIG;
  assert.ok(signer && signerConfig && verifierBin && trustConfig, "T18 must provide the pinned signer and verifier fixtures");
  const root = await mkdtemp(join(tmpdir(), "veraxiv-eval-trust-"));
  await chmod(root, 0o700);
  t.after(async () => { await import("node:fs/promises").then(({ rm }) => rm(root, { recursive: true, force: true })); });
  const config = JSON.parse(await readFile(trustConfig, "utf8"));
  await writeFile(join(root, "tenant-eval-fixture.json"), JSON.stringify(config), { mode: 0o600, flag: "wx" });
  const payload = {
    schema_version: "1.0", tenant_id: "tenant-eval-fixture", kind: "decision-evaluation",
    issuer: "veraxiv-evaluation-fixture", algorithm: "Ed25519", key_id: "evaluation-key",
    issued_at: "2026-10-08T00:00:00.000Z", evaluation_kind: "OFFLINE_EVALUATION",
    contract_id: "scope-match", contract_version: 1, contract_digest: `sha256:${"1".repeat(64)}`,
    contract_semantic_digest: `sha256:${"2".repeat(64)}`, dataset_id: "dataset-a", dataset_version: 1,
    dataset_manifest_digest: `sha256:${"3".repeat(64)}`, dataset_digest: `sha256:${"4".repeat(64)}`,
    provider_id: "provider-a", provider_model: "model-a", provider_version: "v1",
    report_digest: `sha256:${"5".repeat(64)}`, sample_count: 12, qualification_pass: false,
  };
  const signed = spawnSync(signer, [signerConfig], { input: JSON.stringify(payload), encoding: "utf8", timeout: 5000 });
  assert.equal(signed.status, 0, signed.stderr);
  const envelope = JSON.parse(signed.stdout);
  const verifier = new RustDecisionEvaluationVerifier(verifierBin, root);
  const result = await verifier.verify("tenant-eval-fixture", envelope);
  assert.equal(result.payload.report_digest, payload.report_digest);
  assert.equal(result.facts.tenant_id, "tenant-eval-fixture");
  const tampered = structuredClone(envelope);
  tampered.payload.qualification_pass = true;
  await assert.rejects(verifier.verify("tenant-eval-fixture", tampered), /SIGNATURE_INVALID/);
  await assert.rejects(verifier.verify("tenant-other", envelope), /TRUST_UNAVAILABLE/);
  await chmod(join(root, "tenant-eval-fixture.json"), 0o666);
  await assert.rejects(verifier.verify("tenant-eval-fixture", envelope), /TRUST_UNAVAILABLE/);
});

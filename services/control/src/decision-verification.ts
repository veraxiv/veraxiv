import { createHash } from "node:crypto";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {readTenantTrust} from "./tenant-trust.js";
import { spawnSync } from "node:child_process";

export type DecisionVerification = Readonly<{
  status: "VERIFIED" | "INVALID" | "NOT_CONFIGURED" | "UNAVAILABLE";
  facts?: Readonly<{ tenant_id: string; kind: string; issuer: string; key_id: string; issued_at: string; algorithm: string }>;
}>;

const invalid = (): DecisionVerification => Object.freeze({ status: "INVALID" });
const unavailable = (): DecisionVerification => Object.freeze({ status: "UNAVAILABLE" });
const notConfigured = (): DecisionVerification => Object.freeze({ status: "NOT_CONFIGURED" });

function canonicalJson(value: unknown, depth = 0): string {
  if (depth > 32) throw new Error("LIMIT");
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    if (typeof value === "string" && Buffer.byteLength(value, "utf8") > 65_536) throw new Error("LIMIT");
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isSafeInteger(value) && Number.isInteger(value)) throw new Error("NUMBER");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (value.length > 1024) throw new Error("LIMIT");
    return `[${value.map((item) => canonicalJson(item, depth + 1)).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > 256) throw new Error("LIMIT");
    entries.sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item, depth + 1)}`).join(",")}}`;
  }
  throw new Error("TYPE");
}

export function policyDecisionEnvelopeDigest(envelope: unknown): string {
  const encoded = Buffer.from(canonicalJson(envelope), "utf8");
  if (encoded.length > 1_048_576) throw new Error("LIMIT");
  return `sha256:${createHash("sha256").update(encoded).digest("hex")}`;
}

function decisionTrust(tenantId: string) {
  const explicit = Boolean(process.env.VERAXIV_DECISION_TRUST_CONFIG || process.env.VERAXIV_DECISION_TRUST_DIRECTORY);
  const configured = explicit
    ? readTenantTrust(tenantId, "VERAXIV_DECISION_TRUST_CONFIG", "VERAXIV_DECISION_TRUST_DIRECTORY")
    : readTenantTrust(tenantId, "VERAXIV_RECEIPT_TRUST_CONFIG", "VERAXIV_RECEIPT_TRUST_DIRECTORY");
  if (!configured) return undefined;
  const value = configured.value;
  if ((explicit ? value.expected_kind !== "policy-decision" || value.trusted_tenant !== tenantId : value.tenant_id !== tenantId)
    || typeof value.p256_enabled !== "boolean" || !Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 256) return undefined;
  if (value.keys.some((key) => !key || typeof key !== "object" || Array.isArray(key)
    || key.tenant_id !== tenantId || typeof key.kind !== "string" || typeof key.issuer !== "string"
    || typeof key.key_id !== "string" || typeof key.public_key !== "string")) return undefined;
  const keys = value.keys.filter((key) => key.kind === "policy-decision");
  if (keys.length === 0) return undefined;
  return {expected_kind:"policy-decision",trusted_tenant:tenantId,p256_enabled:value.p256_enabled,keys};
}

/** Verify a stored signed policy decision using the pinned Rust crypto verifier. */
export function verifyPolicyDecision(tenantId: string, envelope: unknown, expectedDigest: string): DecisionVerification {
  const verifier = process.env.VERAXIV_DECISION_VERIFY_BIN ?? process.env.VERAXIV_CRYPTO_VERIFY_BIN;
  if (!verifier || !verifier.startsWith("/")) return notConfigured();
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId) || !/^sha256:[0-9a-f]{64}$/.test(expectedDigest)
    || !envelope || typeof envelope !== "object" || Array.isArray(envelope)) return invalid();
  const value = envelope as Record<string, unknown>;
  const payload = value.payload;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return invalid();
  const facts = payload as Record<string, unknown>;
  if (facts.kind !== "policy-decision" || facts.tenant_id !== tenantId
    || typeof facts.issuer !== "string" || typeof facts.key_id !== "string"
    || typeof facts.issued_at !== "string" || typeof facts.algorithm !== "string") return invalid();
  let bytes: Buffer;
  try {
    bytes = Buffer.from(canonicalJson(value), "utf8");
    if (bytes.length > 1_048_576 || policyDecisionEnvelopeDigest(value) !== expectedDigest) return invalid();
  } catch { return invalid(); }
  let directory: string | undefined;
  try {
    const trust = decisionTrust(tenantId);
    if (!trust) return notConfigured();
    directory = mkdtempSync(join(tmpdir(),"veraxiv-decision-trust-"));
    const trustPath = join(directory,"trust.json");
    writeFileSync(trustPath,JSON.stringify(trust),{mode:0o600,flag:"wx"});
    const result = spawnSync(verifier, [trustPath], {
      input: bytes, encoding: "buffer", timeout: 3_000, maxBuffer: 32_768,
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: "C", LC_ALL: "C" },
    });
    if (result.error) return unavailable();
    if (result.status !== 0) return invalid();
    let verified: Record<string, unknown>;
    try { verified = JSON.parse(Buffer.from(result.stdout ?? "").toString("utf8")) as Record<string, unknown>; }
    catch { return unavailable(); }
    if (verified.kind !== "policy-decision" || verified.tenant_id !== tenantId || verified.issuer !== facts.issuer
      || verified.key_id !== facts.key_id || verified.issued_at !== facts.issued_at || verified.algorithm !== facts.algorithm) return invalid();
    return Object.freeze({ status: "VERIFIED", facts: Object.freeze({ tenant_id: tenantId, kind: "policy-decision", issuer: facts.issuer, key_id: facts.key_id, issued_at: facts.issued_at, algorithm: facts.algorithm }) });
  } catch {return unavailable();}
  finally {if (directory) rmSync(directory,{recursive:true,force:true});}
}

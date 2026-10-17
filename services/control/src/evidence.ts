import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { readTenantTrust } from "./tenant-trust.js";

export type EvidenceCheck =
  | "PASS"
  | "FAIL"
  | "NOT_PROVIDED"
  | "NOT_REQUIRED"
  | "UNAVAILABLE";
export type EvidenceVerificationStatus =
  | "VERIFIED_UNDER_POLICY"
  | "INCOMPLETE"
  | "INVALID"
  | "NOT_CONFIGURED"
  | "UNAVAILABLE";
export type EvidenceChecks = Readonly<{
  action_digest: EvidenceCheck;
  evidence_root: EvidenceCheck;
  issuer_at_issuance: EvidenceCheck;
  policy_digest: EvidenceCheck;
  schema: EvidenceCheck;
  signature: EvidenceCheck;
  transparency: EvidenceCheck;
  signals?: EvidenceCheck;
}>;
export type EvidenceRecord = Readonly<{
  receiptId: string;
  actionId: string;
  actionDigest: string;
  receiptDigest: string;
  logId: string;
  treeSize: number;
  appendedAt: string;
  status: EvidenceVerificationStatus;
  checks?: EvidenceChecks;
  diagnostics?: readonly string[];
  bundle?: ReceiptBundle;
}>;
export type ReceiptBundle = Readonly<Record<string, unknown>>;

const sha256 = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest();
const hexDigest = (bytes: Uint8Array) =>
  `sha256:${Buffer.from(bytes).toString("hex")}`;
const leafHash = (envelope: Uint8Array) =>
  sha256(Buffer.concat([Buffer.from([0]), Buffer.from(envelope)]));
const nodeHash = (left: Uint8Array, right: Uint8Array) =>
  sha256(
    Buffer.concat([Buffer.from([1]), Buffer.from(left), Buffer.from(right)]),
  );

function largestPowerBelow(value: number) {
  let power = 1;
  while (power * 2 < value) power *= 2;
  return power;
}

export const receiptLeafHash = (envelope: Uint8Array) =>
  hexDigest(leafHash(envelope));
type ProofNode = Readonly<{
  hash: Buffer;
  size: number;
  left?: ProofNode;
  right?: ProofNode;
}>;
/** Reuse one bounded Merkle tree across a page's receipts. Stored hashes are
 * untrusted until the selected envelope leaf and signed checkpoint root match. */
export function inclusionProofTree(hashes: readonly string[], logId: string) {
  if (
    hashes.length < 1 ||
    hashes.length > 100_000 ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(logId)
  )
    throw new Error("PROOF_ENTRY_LIMIT");
  const leaves = hashes.map((hash) => {
    if (!/^sha256:[0-9a-f]{64}$/.test(hash))
      throw new Error("INVALID_LEAF_HASH");
    return Buffer.from(hash.slice(7), "hex");
  });
  function build(start: number, size: number): ProofNode {
    if (size === 1) return { hash: leaves[start]!, size };
    const split = largestPowerBelow(size),
      left = build(start, split),
      right = build(start + split, size - split);
    return { hash: nodeHash(left.hash, right.hash), size, left, right };
  }
  const root = build(0, leaves.length);
  return Object.freeze({
    proof(index: number) {
      if (!Number.isSafeInteger(index) || index < 0 || index >= leaves.length)
        throw new Error("INVALID_LEAF_INDEX");
      function path(node: ProofNode, at: number): string[] {
        if (node.size === 1) return [];
        if (!node.left || !node.right) throw new Error("INVALID_PROOF_TREE");
        // Preserve the native verifier's recursive wire ordering: a right
        // subtree is preceded by its left sibling, rather than a flat audit path.
        return at < node.left.size
          ? [...path(node.left, at), hexDigest(node.right.hash)]
          : [
              hexDigest(node.left.hash),
              ...path(node.right, at - node.left.size),
            ];
      }
      return Object.freeze({
        log_id: logId,
        leaf_index: index,
        tree_size: leaves.length,
        siblings: Object.freeze(path(root, index)),
        root_hash: hexDigest(root.hash),
      });
    },
  });
}
export function buildInclusionProof(
  envelopes: readonly Uint8Array[],
  index: number,
  logId: string,
) {
  if (envelopes.length > 10_000) throw new Error("PROOF_ENTRY_LIMIT");
  return inclusionProofTree(envelopes.map(receiptLeafHash), logId).proof(index);
}

export function verifyReceiptBundle(
  tenantId: string,
  bundle: ReceiptBundle,
): Readonly<{
  status: EvidenceVerificationStatus;
  checks?: EvidenceChecks;
  diagnostics?: readonly string[];
}> {
  const verifier = process.env.VERAXIV_RECEIPT_VERIFY_BIN;
  if (
    !verifier ||
    (!process.env.VERAXIV_RECEIPT_TRUST_CONFIG &&
      !process.env.VERAXIV_RECEIPT_TRUST_DIRECTORY)
  )
    return Object.freeze({ status: "NOT_CONFIGURED" });
  const directory = mkdtempSync(join(tmpdir(), "veraxiv-evidence-"));
  const bundlePath = join(directory, "receipt-bundle.json");
  try {
    const configured = readTenantTrust(
      tenantId,
      "VERAXIV_RECEIPT_TRUST_CONFIG",
      "VERAXIV_RECEIPT_TRUST_DIRECTORY",
    );
    if (!configured) return Object.freeze({ status: "NOT_CONFIGURED" });
    const trust = configured.value;
    if (
      trust.tenant_id !== tenantId ||
      trust.require_transparency !== true ||
      !Array.isArray(trust.keys) ||
      trust.keys.length === 0
    )
      return Object.freeze({ status: "NOT_CONFIGURED" });
    const kinds = new Set<string>();
    for (const value of trust.keys) {
      if (!value || typeof value !== "object")
        return Object.freeze({ status: "NOT_CONFIGURED" });
      const key = value as Record<string, unknown>;
      if (key.tenant_id !== tenantId || typeof key.kind !== "string")
        return Object.freeze({ status: "NOT_CONFIGURED" });
      kinds.add(key.kind);
    }
    if (!kinds.has("execution-receipt") || !kinds.has("log-checkpoint"))
      return Object.freeze({ status: "NOT_CONFIGURED" });
    writeFileSync(bundlePath, JSON.stringify(bundle), {
      mode: 0o600,
      flag: "wx",
    });
    const trustPath = join(directory, "trust.json");
    writeFileSync(trustPath, configured.bytes, { mode: 0o600, flag: "wx" });
    const result = spawnSync(verifier, [trustPath, bundlePath], {
      encoding: "buffer",
      timeout: 3_000,
      maxBuffer: 32_768,
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        LANG: "C",
        LC_ALL: "C",
      },
    });
    if (result.error) return Object.freeze({ status: "UNAVAILABLE" });
    let output: Record<string, unknown>;
    try {
      output = JSON.parse(
        Buffer.from(result.stdout ?? "").toString("utf8"),
      ) as Record<string, unknown>;
    } catch {
      return Object.freeze({
        status: result.status === 0 ? "UNAVAILABLE" : "INVALID",
      });
    }
    const status = output.status;
    if (
      status !== "VERIFIED_UNDER_POLICY" &&
      status !== "INCOMPLETE" &&
      status !== "INVALID"
    )
      return Object.freeze({
        status: result.status === 0 ? "UNAVAILABLE" : "INVALID",
      });
    const checks = output.checks;
    const diagnostics = output.diagnostic_codes;
    if (!checks || typeof checks !== "object" || !Array.isArray(diagnostics))
      return Object.freeze({ status: "UNAVAILABLE" });
    return Object.freeze({
      status,
      checks: Object.freeze(checks as EvidenceChecks),
      diagnostics: Object.freeze(
        diagnostics.filter(
          (item): item is string =>
            typeof item === "string" && /^[A-Z0-9-]{1,64}$/.test(item),
        ),
      ),
    });
  } catch {
    return Object.freeze({ status: "UNAVAILABLE" });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

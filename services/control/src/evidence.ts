import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { readTenantTrust } from "./tenant-trust.js";
import { canonicalJson } from "./canonical-json.js";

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

/** Assemble public committed source and log proof; the returned value still
 * requires verification under separately configured tenant trust. */
export function assembleGenericReceiptBundle(row:Readonly<{tenantId:string;actionId:string;receiptId:string;authorizationId:string;status:string;bundle:unknown;commitment:unknown}>):ReceiptBundle {
  const invalid=()=>{throw new Error('GENERIC_EVIDENCE_INVALID');};
  const object=(value:unknown):Record<string,unknown>=>value!==null&&typeof value==='object'&&!Array.isArray(value)?value as Record<string,unknown>:invalid();
  if(row.status!=='COMMITTED'||! /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.tenantId)||! /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.actionId)||! /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.authorizationId))return invalid();
  const source=object(row.bundle),commitment=object(row.commitment);
  const action=object(source.action),disclosure=object(source.disclosure),payload=object(disclosure.payload),admission=object(object(source.admission).payload);
  if(source.schema_version!=='2.0'||Object.hasOwn(source,'transparency')||action.tenant_id!==row.tenantId||action.action_id!==row.actionId||payload.tenant_id!==row.tenantId||payload.action_id!==row.actionId||admission.authorization_id!==row.authorizationId||admission.action_id!==row.actionId)return invalid();
  const expectedReceiptId='v2:'+createHash('sha256').update(row.actionId,'utf8').digest('hex');
  const disclosureBytes=Buffer.from(canonicalJson(disclosure),'utf8');
  if(disclosureBytes.length>1_048_576||commitment.schema_version!=='2.0'||row.receiptId!==expectedReceiptId||commitment.receipt_id!==expectedReceiptId||commitment.receipt_digest!=='sha256:'+createHash('sha256').update(disclosureBytes).digest('hex'))return invalid();
  const checkpoint=object(commitment.checkpoint),checkpointPayload=object(checkpoint.payload),inclusion=object(commitment.inclusion),consistency=object(commitment.consistency);
  if(checkpointPayload.tenant_id!==row.tenantId||checkpointPayload.log_id!==inclusion.log_id||checkpointPayload.log_id!==consistency.log_id)return invalid();
  const assembled={...source,transparency:{checkpoint,inclusion,consistency}};
  if(Buffer.byteLength(canonicalJson(assembled),'utf8')>1_048_576)return invalid();
  return Object.freeze(assembled);
}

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
  timeoutMs = 3_000,
): Readonly<{
  status: EvidenceVerificationStatus;
  checks?: EvidenceChecks;
  diagnostics?: readonly string[];
}> {
  return verifyBundle(tenantId,bundle,timeoutMs,false);
}

/** Verify a complete generic-v2 bundle with separately configured tenant roots.
 * This returns evidence status only; it is not an execution permit. */
export function verifyGenericReceiptBundle(tenantId:string,bundle:ReceiptBundle,timeoutMs=3_000):Readonly<{
  status:EvidenceVerificationStatus; diagnostics?:readonly string[];
}> {
  if(bundle.schema_version!=='2.0')return Object.freeze({status:'INVALID'});
  return verifyBundle(tenantId,bundle,timeoutMs,true);
}

function verifyBundle(tenantId:string,bundle:ReceiptBundle,timeoutMs:number,generic:boolean):Readonly<{
  status:EvidenceVerificationStatus; checks?:EvidenceChecks; diagnostics?:readonly string[];
}> {
  if(!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>3_000)return Object.freeze({status:'UNAVAILABLE'});
  const verifier = process.env.VERAXIV_RECEIPT_VERIFY_BIN;
  if (
    !verifier ||
    (!process.env.VERAXIV_RECEIPT_TRUST_CONFIG &&
      !process.env.VERAXIV_RECEIPT_TRUST_DIRECTORY)
  )
    return Object.freeze({ status: "NOT_CONFIGURED" });
  let directory: string;
  try {
    directory = mkdtempSync(join(tmpdir(), "veraxiv-evidence-"));
  } catch {
    return Object.freeze({ status: "UNAVAILABLE" });
  }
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
    if (!kinds.has(generic ? "generic-receipt-disclosure" : "execution-receipt") || !kinds.has("log-checkpoint"))
      return Object.freeze({ status: "NOT_CONFIGURED" });
    writeFileSync(bundlePath, JSON.stringify(bundle), {
      mode: 0o600,
      flag: "wx",
    });
    const trustPath = join(directory, "trust.json");
    writeFileSync(trustPath, configured.bytes, { mode: 0o600, flag: "wx" });
    const result = spawnSync(verifier, [trustPath, bundlePath], {
      encoding: "buffer",
      timeout: timeoutMs,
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
    if (generic && (output.schema_version !== "2.0" || result.status !== (status === "VERIFIED_UNDER_POLICY" ? 0 : status === "INCOMPLETE" ? 2 : 1)))
      return Object.freeze({status:"UNAVAILABLE"});
    if ((!generic && (!checks || typeof checks !== "object")) || !Array.isArray(diagnostics))
      return Object.freeze({ status: "UNAVAILABLE" });
    return Object.freeze({
      status,
      ...(!generic ? {checks:Object.freeze(checks as EvidenceChecks)} : {}),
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
    try {
      rmSync(directory, { recursive: true, force: true });
    } catch {
      return Object.freeze({ status: "UNAVAILABLE" });
    }
  }
}

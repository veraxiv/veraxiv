import { createHash } from "node:crypto";
import type { EvidenceRecord } from "./evidence.js";
import type { ActionSnapshot, Incident, OperationalAudit } from "./operations.js";

const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const digestPattern = /^sha256:[0-9a-f]{64}$/;
const timestamp = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const canonicalJson = (value: unknown, depth = 0): string => {
  if (depth > 32) throw new Error("EXPORT_DEPTH_LIMIT");
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value) || Number.isInteger(value) && !Number.isSafeInteger(value)) throw new Error("EXPORT_NUMBER_INVALID");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (value.length > 10_000) throw new Error("EXPORT_ARRAY_LIMIT");
    return `[${value.map((item) => canonicalJson(item, depth + 1)).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > 256) throw new Error("EXPORT_OBJECT_LIMIT");
    entries.sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item, depth + 1)}`).join(",")}}`;
  }
  throw new Error("EXPORT_VALUE_INVALID");
};

const hash = (domain: string, value: unknown) => `sha256:${createHash("sha256").update(`veraxiv:${domain}:v1\0`, "utf8").update(canonicalJson(value), "utf8").digest("hex")}`;
const objectDigest = (value: unknown) => hash("incident-export-object", value);
const manifestDigest = (value: unknown) => hash("incident-export-manifest", value);

export type IncidentExportInput = Readonly<{
  tenantId: string;
  generatedAt: string;
  incident: Incident;
  action?: ActionSnapshot | undefined;
  timeline: readonly OperationalAudit[];
  receipts: readonly EvidenceRecord[];
}>;

export type IncidentExport = Readonly<{
  schema_version: "1.0";
  kind: "veraxiv-incident-export";
  tenant_id: string;
  generated_at: string;
  incident: Readonly<{ object: Readonly<Record<string, unknown>>; digest: string }>;
  action: Readonly<{ status: "INCLUDED" | "UNAVAILABLE"; object?: Readonly<Record<string, unknown>>; digest?: string }>;
  timeline: Readonly<{ entries: readonly Readonly<Record<string, unknown>>[]; digest: string }>;
  receipts: readonly Readonly<Record<string, unknown>>[];
  receipt_evidence: "PRESENT" | "NONE";
  redactions: readonly string[];
  completeness: "COMPLETE" | "INCOMPLETE";
  manifest_digest: string;
}>;

/** Builds a tenant-scoped incident export from already-authorized source records.
 * Sensitive free-form incident state is never copied; proof bytes are opt-in. */
export function buildIncidentExport(input: IncidentExportInput, discloseProof = false): IncidentExport {
  if (!identifier.test(input.tenantId) || !timestamp.test(input.generatedAt)
    || input.incident.tenantId !== input.tenantId || !identifier.test(input.incident.id)
    || !identifier.test(input.incident.actionId) || !Number.isSafeInteger(input.incident.version) || input.incident.version < 1) {
    throw new Error("INCIDENT_EXPORT_SCOPE_INVALID");
  }
  const incidentObject = Object.freeze({
    incident_id: input.incident.id,
    action_id: input.incident.actionId,
    action_version: input.incident.actionVersion,
    version: input.incident.version,
    status: input.incident.status,
    opened_at: input.incident.openedAt,
    updated_at: input.incident.updatedAt,
    ...(input.incident.disposition ? { disposition: input.incident.disposition } : {}),
  });
  const actionObject = input.action && input.action.tenantId === input.tenantId
    && input.action.actionId === input.incident.actionId && input.action.version === input.incident.actionVersion
    ? Object.freeze({
      action_id: input.action.actionId,
      version: input.action.version,
      principal_id: input.action.principalId,
      action_digest: input.action.actionDigest,
      decision: input.action.decision,
      reason_codes: [...input.action.reasonCodes],
      execution: input.action.execution,
      reconciliation: input.action.reconciliation,
      assurance: input.action.assurance,
      receipt_status: input.action.receiptStatus,
      log_status: input.action.logStatus,
      observed_at: input.action.observedAt,
    })
    : undefined;
  if (input.action && input.action.tenantId !== input.tenantId) throw new Error("INCIDENT_EXPORT_SCOPE_INVALID");
  if (input.timeline.some((entry) => entry.tenantId !== input.tenantId || entry.objectId !== input.incident.id || entry.objectType !== "incident")) {
    throw new Error("INCIDENT_EXPORT_TIMELINE_SCOPE_INVALID");
  }
  const entries = input.timeline
    .map((entry) => {
      if (!identifier.test(entry.actorPrincipalId) || !timestamp.test(entry.occurredAt)
        || !Number.isSafeInteger(entry.objectVersion) || entry.objectVersion < 1) throw new Error("INCIDENT_EXPORT_TIMELINE_INVALID");
      return Object.freeze({
        event_id: entry.eventId,
        actor_principal_id: entry.actorPrincipalId,
        object_version: entry.objectVersion,
        operation: entry.operation,
        occurred_at: entry.occurredAt,
      });
    })
    .sort((left, right) => String(left.occurred_at).localeCompare(String(right.occurred_at))
      || Number(left.object_version) - Number(right.object_version) || String(left.event_id).localeCompare(String(right.event_id)));
  if (entries.length > 0 && entries.some((entry, index) => Number(entry.object_version) !== index + 1)) {
    throw new Error("INCIDENT_EXPORT_TIMELINE_GAP");
  }
  const matchingReceipts = input.receipts.filter((receipt) => receipt.actionId === input.incident.actionId);
  if (matchingReceipts.length > 100) throw new Error("INCIDENT_EXPORT_RECEIPT_LIMIT");
  const receiptObjects = matchingReceipts
    .map((receipt) => {
      const include = discloseProof && receipt.status === "VERIFIED_UNDER_POLICY" && receipt.bundle !== undefined;
      const item = {
        receipt_id: receipt.receiptId,
        receipt_digest: receipt.receiptDigest,
        status: receipt.status,
        disclosure: include ? "INCLUDED" : receipt.status === "UNAVAILABLE" ? "UNAVAILABLE" : "REDACTED",
        ...(include ? { proof: receipt.bundle } : {}),
      };
      return Object.freeze({ ...item, digest: objectDigest(item) });
    });
  const redactions = [
    "incident.summary",
    "incident.expected_state",
    "incident.observed_state",
    "action.expected_state",
    "action.observed_state",
    ...receiptObjects.filter((item) => item.disclosure !== "INCLUDED").map((item) => `receipts.${item.receipt_id}.proof`),
  ];
  const base: Omit<IncidentExport, "manifest_digest"> = Object.freeze({
    schema_version: "1.0",
    kind: "veraxiv-incident-export",
    tenant_id: input.tenantId,
    generated_at: input.generatedAt,
    incident: Object.freeze({ object: incidentObject, digest: objectDigest(incidentObject) }),
    action: actionObject
      ? Object.freeze({ status: "INCLUDED" as const, object: actionObject, digest: objectDigest(actionObject) })
      : Object.freeze({ status: "UNAVAILABLE" as const }),
    timeline: Object.freeze({ entries: Object.freeze(entries), digest: objectDigest(entries) }),
    receipts: Object.freeze(receiptObjects),
    receipt_evidence: receiptObjects.length ? "PRESENT" : "NONE",
    redactions: Object.freeze(redactions),
    completeness: actionObject && entries.length > 0 && receiptObjects.length > 0 && receiptObjects.every((receipt) => receipt.disclosure === "INCLUDED") ? "COMPLETE" : "INCOMPLETE",
  });
  return Object.freeze({ ...base, manifest_digest: manifestDigest(base) });
}

export type IncidentExportVerification = Readonly<{
  status: "VERIFIED" | "INCOMPLETE" | "INVALID" | "UNPINNED";
  root_pinned: boolean;
  diagnostics: readonly string[];
}>;

/** Checks transport integrity and tenant scope. `VERIFIED` additionally needs
 * the expected manifest digest from an independent trusted channel; this does
 * not replace signature/transparency verification of disclosed proof bytes. */
export function verifyIncidentExport(expectedTenant: string, candidate: unknown, expectedDigest?: string): IncidentExportVerification {
  const diagnostics: string[] = [];
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) return Object.freeze({ status: "INVALID", root_pinned: false, diagnostics: Object.freeze(["EXPORT_SHAPE_INVALID"]) });
  const value = candidate as Record<string, unknown>;
  const exportFields = ["schema_version", "kind", "tenant_id", "generated_at", "incident", "action", "timeline", "receipts", "receipt_evidence", "redactions", "completeness", "manifest_digest"];
  if (Object.keys(value).some((key) => !exportFields.includes(key))) diagnostics.push("EXPORT_FIELDS_INVALID");
  if (!identifier.test(expectedTenant) || value.schema_version !== "1.0" || value.kind !== "veraxiv-incident-export" || value.tenant_id !== expectedTenant) diagnostics.push("EXPORT_SCOPE_OR_VERSION_INVALID");
  if (!value.incident || typeof value.incident !== "object" || !value.timeline || typeof value.timeline !== "object" || !Array.isArray(value.receipts)
    || !Array.isArray(value.redactions) || !digestPattern.test(String(value.manifest_digest))) diagnostics.push("EXPORT_SHAPE_INVALID");
  if (diagnostics.length) return Object.freeze({ status: "INVALID", root_pinned: false, diagnostics: Object.freeze(diagnostics) });
  try {
    const incident = value.incident as Record<string, unknown>;
    const timeline = value.timeline as Record<string, unknown>;
    const action = value.action as Record<string, unknown>;
    const incidentFields = ["incident_id", "action_id", "action_version", "version", "status", "opened_at", "updated_at", "disposition"];
    if (!incident.object || typeof incident.object !== "object" || Array.isArray(incident.object) || Object.keys(incident.object as object).some((key) => !incidentFields.includes(key))) diagnostics.push("INCIDENT_FIELDS_INVALID");
    if (!incident.object || typeof incident.object !== "object" || objectDigest(incident.object) !== incident.digest) diagnostics.push("INCIDENT_DIGEST_MISMATCH");
    const incidentObject = incident.object as Record<string, unknown>;
    if (!identifier.test(String(incidentObject.incident_id)) || !identifier.test(String(incidentObject.action_id))
      || !Number.isSafeInteger(incidentObject.action_version) || Number(incidentObject.action_version) < 1
      || !Number.isSafeInteger(incidentObject.version) || Number(incidentObject.version) < 1) diagnostics.push("INCIDENT_IDENTITY_INVALID");
    const timelineFields = ["event_id", "actor_principal_id", "object_version", "operation", "occurred_at"];
    if (!Array.isArray(timeline.entries) || timeline.entries.some((entry) => !entry || typeof entry !== "object" || Object.keys(entry).some((key) => !timelineFields.includes(key)))) diagnostics.push("TIMELINE_FIELDS_INVALID");
    if (Array.isArray(timeline.entries) && timeline.entries.some((entry, index) => Number((entry as Record<string, unknown>).object_version) !== index + 1)) diagnostics.push("TIMELINE_GAP");
    if (!Array.isArray(timeline.entries) || objectDigest(timeline.entries) !== timeline.digest) diagnostics.push("TIMELINE_DIGEST_MISMATCH");
    if (!action || !["INCLUDED", "UNAVAILABLE"].includes(String(action.status))) diagnostics.push("ACTION_STATUS_INVALID");
    if (action?.status === "INCLUDED" && (!action.object || typeof action.object !== "object" || Array.isArray(action.object) || objectDigest(action.object) !== action.digest)) diagnostics.push("ACTION_DIGEST_MISMATCH");
    if (action?.status === "UNAVAILABLE" && (Object.hasOwn(action, "object") || Object.hasOwn(action, "digest"))) diagnostics.push("ACTION_UNAVAILABLE_HAS_DATA");
    const actionFields = ["action_id", "version", "principal_id", "action_digest", "decision", "reason_codes", "execution", "reconciliation", "assurance", "receipt_status", "log_status", "observed_at"];
    if (action?.status === "INCLUDED" && (!action.object || typeof action.object !== "object" || Array.isArray(action.object) || Object.keys(action.object as object).some((key) => !actionFields.includes(key)))) diagnostics.push("ACTION_FIELDS_INVALID");
    if (action?.status === "INCLUDED") {
      const actionObject = action.object as Record<string, unknown>;
      if (actionObject.action_id !== incidentObject.action_id || actionObject.version !== incidentObject.action_version
        || !digestPattern.test(String(actionObject.action_digest))) diagnostics.push("ACTION_BINDING_INVALID");
    }
    for (const item of value.receipts as unknown[]) {
      if (!item || typeof item !== "object" || Array.isArray(item)) { diagnostics.push("RECEIPT_ENTRY_INVALID"); continue; }
      const receipt = item as Record<string, unknown>;
      const { digest, ...content } = receipt;
      if (!digestPattern.test(String(digest)) || objectDigest(content) !== digest) diagnostics.push("RECEIPT_DIGEST_MISMATCH");
      const receiptFields = ["receipt_id", "receipt_digest", "status", "disclosure", "proof", "digest"];
      if (Object.keys(receipt).some((key) => !receiptFields.includes(key))
        || !identifier.test(String(receipt.receipt_id)) || !digestPattern.test(String(receipt.receipt_digest))
        || !["VERIFIED_UNDER_POLICY", "INCOMPLETE", "INVALID", "NOT_CONFIGURED", "UNAVAILABLE"].includes(String(receipt.status))) diagnostics.push("RECEIPT_FIELDS_INVALID");
      if (receipt.disclosure === "INCLUDED" && (!receipt.proof || typeof receipt.proof !== "object")) diagnostics.push("DISCLOSED_PROOF_MISSING");
      if (receipt.disclosure === "INCLUDED" && receipt.status !== "VERIFIED_UNDER_POLICY") diagnostics.push("UNVERIFIED_PROOF_DISCLOSED");
      if (receipt.disclosure === "UNAVAILABLE" && receipt.status !== "UNAVAILABLE") diagnostics.push("UNAVAILABLE_STATUS_MISMATCH");
      if (!["INCLUDED", "REDACTED", "UNAVAILABLE"].includes(String(receipt.disclosure))) diagnostics.push("RECEIPT_DISCLOSURE_INVALID");
      if (receipt.disclosure !== "INCLUDED" && Object.hasOwn(receipt, "proof")) diagnostics.push("REDACTED_PROOF_PRESENT");
      if (receipt.disclosure !== "INCLUDED" && !Array.isArray(value.redactions as unknown[]) || receipt.disclosure !== "INCLUDED" && !(value.redactions as unknown[]).includes(`receipts.${receipt.receipt_id}.proof`)) diagnostics.push("REDACTION_NOT_DECLARED");
    }
    const requiredRedactions = ["incident.summary", "incident.expected_state", "incident.observed_state", "action.expected_state", "action.observed_state"];
    if (requiredRedactions.some((field) => !(value.redactions as unknown[]).includes(field))) diagnostics.push("REDACTION_CATALOG_INVALID");
    if (value.receipt_evidence !== ((value.receipts as unknown[]).length ? "PRESENT" : "NONE")) diagnostics.push("RECEIPT_EVIDENCE_STATUS_INVALID");
    if (value.completeness !== "COMPLETE" && value.completeness !== "INCOMPLETE") diagnostics.push("COMPLETENESS_INVALID");
    const independentlyComplete = action?.status === "INCLUDED" && Array.isArray(timeline.entries) && timeline.entries.length > 0
      && (value.receipts as unknown[]).length > 0
      && (value.receipts as Record<string, unknown>[]).every((item) => item.disclosure === "INCLUDED");
    if (value.completeness === "COMPLETE" && !independentlyComplete) diagnostics.push("COMPLETENESS_CLAIM_INVALID");
    const { manifest_digest: _manifestDigest, ...unsigned } = value;
    const calculated = manifestDigest(unsigned);
    if (calculated !== value.manifest_digest) diagnostics.push("MANIFEST_DIGEST_MISMATCH");
    const rootPinned = expectedDigest !== undefined && digestPattern.test(expectedDigest) && expectedDigest === value.manifest_digest;
    if (expectedDigest !== undefined && !rootPinned) diagnostics.push("EXPECTED_ROOT_MISMATCH");
    if (diagnostics.length) return Object.freeze({ status: "INVALID", root_pinned: rootPinned, diagnostics: Object.freeze(diagnostics) });
    if (!rootPinned) return Object.freeze({ status: "UNPINNED", root_pinned: false, diagnostics: Object.freeze(["EXPECTED_ROOT_REQUIRED"]) });
    const incomplete = !independentlyComplete || value.completeness !== "COMPLETE";
    return Object.freeze({ status: incomplete ? "INCOMPLETE" : "VERIFIED", root_pinned: true, diagnostics: Object.freeze(incomplete ? ["DISCLOSURES_INCOMPLETE"] : []) });
  } catch {
    return Object.freeze({ status: "INVALID", root_pinned: false, diagnostics: Object.freeze(["EXPORT_CANONICALIZATION_FAILED"]) });
  }
}

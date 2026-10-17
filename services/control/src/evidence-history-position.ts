import { createHash } from "node:crypto";
import { rejectDuplicateJsonKeys } from "./strict-json.js";
export type EvidenceLogHead = Readonly<{ logId: string; treeSize: number }>;
export type EvidenceHistoryPosition = Readonly<{
  schema_version: "1.0";
  tenantId: string;
  queryDigest: string;
  expiresAt: number;
  heads: readonly EvidenceLogHead[];
  after: Readonly<{ logId: string; treeSize: number }> | null;
}>;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function binding(query: string, filters: Readonly<Record<string, unknown>>) {
  return createHash("sha256")
    .update(
      JSON.stringify([
        query,
        Object.entries(filters).sort(([a], [b]) => a.localeCompare(b)),
      ]),
    )
    .digest("hex");
}
function valid(
  value: unknown,
  tenantId: string,
  query: string,
  filters: Readonly<Record<string, unknown>>,
  now: number,
): value is EvidenceHistoryPosition {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const p = value as Record<string, unknown>;
  if (
    Object.keys(p).sort().join(",") !==
      "after,expiresAt,heads,queryDigest,schema_version,tenantId" ||
    p.schema_version !== "1.0" ||
    p.tenantId !== tenantId ||
    !id.test(tenantId) ||
    p.queryDigest !== binding(query, filters) ||
    !Number.isSafeInteger(p.expiresAt) ||
    (p.expiresAt as number) <= now ||
    (p.expiresAt as number) > now + 300 ||
    !Array.isArray(p.heads) ||
    p.heads.length > 64
  )
    return false;
  const seen = new Set<string>();
  for (const h of p.heads) {
    if (
      !h ||
      typeof h !== "object" ||
      Array.isArray(h) ||
      Object.keys(h).sort().join(",") !== "logId,treeSize" ||
      typeof h.logId !== "string" ||
      !id.test(h.logId) ||
      !Number.isSafeInteger(h.treeSize) ||
      h.treeSize < 1 ||
      seen.has(h.logId)
    )
      return false;
    seen.add(h.logId);
  }
  if (p.after !== null) {
    const a = p.after as Record<string, unknown>;
    if (
      !a ||
      typeof a !== "object" ||
      Array.isArray(a) ||
      Object.keys(a).sort().join(",") !== "logId,treeSize" ||
      typeof a.logId !== "string" ||
      !Number.isSafeInteger(a.treeSize) ||
      (a.treeSize as number) < 1 ||
      !p.heads.some(
        (h) => h.logId === a.logId && h.treeSize >= (a.treeSize as number),
      )
    )
      return false;
  }
  return true;
}
/** Bounded read position, NOT a signed permission or evidence artifact. The
 * authenticated server tenant and original filters are checked on every page.
 * Head/position changes cannot bypass RLS or establish receipt verification. */
export function evidenceHistoryStart(
  tenantId: string,
  query: string,
  filters: Readonly<Record<string, unknown>>,
  heads: readonly EvidenceLogHead[],
  now: number,
): EvidenceHistoryPosition {
  const p = {
    schema_version: "1.0" as const,
    tenantId,
    queryDigest: binding(query, filters),
    expiresAt: now + 300,
    heads: heads.map((h) => Object.freeze({ ...h })),
    after: null,
  };
  if (!Number.isSafeInteger(now) || !valid(p, tenantId, query, filters, now))
    throw Error("EVIDENCE_HISTORY_UNAVAILABLE");
  return Object.freeze({ ...p, heads: Object.freeze(p.heads) });
}
export function evidenceHistoryDecode(
  cursor: string,
  tenantId: string,
  query: string,
  filters: Readonly<Record<string, unknown>>,
  now: number,
): EvidenceHistoryPosition {
  try {
    if (
      !Number.isSafeInteger(now) ||
      typeof cursor !== "string" ||
      cursor.length < 1 ||
      cursor.length > 16384 ||
      !/^[A-Za-z0-9_-]+$/.test(cursor)
    )
      throw Error();
    const raw = Buffer.from(cursor, "base64url");
    if (raw.toString("base64url") !== cursor) throw Error();
    const text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    rejectDuplicateJsonKeys(text);
    const p: unknown = JSON.parse(text);
    if (!valid(p, tenantId, query, filters, now)) throw Error();
    return Object.freeze({
      ...p,
      heads: Object.freeze(p.heads.map((h) => Object.freeze({ ...h }))),
      after: p.after ? Object.freeze({ ...p.after }) : null,
    });
  } catch {
    throw Error("INVALID_EVIDENCE_CURSOR");
  }
}
export function evidenceHistoryNext(
  position: EvidenceHistoryPosition,
  after: EvidenceLogHead,
): string {
  if (
    Object.keys(after).sort().join(",") !== "logId,treeSize" ||
    !position.heads.some(
      (h) =>
        h.logId === after.logId &&
        Number.isSafeInteger(after.treeSize) &&
        after.treeSize > 0 &&
        after.treeSize <= h.treeSize,
    ) ||
    (position.after &&
      (after.logId < position.after.logId ||
        (after.logId === position.after.logId &&
          after.treeSize >= position.after.treeSize)))
  )
    throw Error("EVIDENCE_HISTORY_POSITION_INVALID");
  const p = { ...position, after };
  const cursor = Buffer.from(JSON.stringify(p)).toString("base64url");
  if (cursor.length > 16384) throw Error("EVIDENCE_HISTORY_UNAVAILABLE");
  return cursor;
}

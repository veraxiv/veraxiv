// Shared bounded JCS serialization; no registry/authentication dependencies.
const invalid=()=>new Error('DECISION_INVENTORY_INVALID');
// The evaluator stores RFC 8785/JCS digests. PostgreSQL JSONB has already
// normalized JSON values, so serialize its values with JCS key ordering and
// reject values outside the evaluator's bounded JSON domain before hashing.
export function canonicalJson(value: unknown, depth = 0): string {
  if (depth > 32) throw invalid();
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    if (typeof value === "string" && Buffer.byteLength(value, "utf8") > 65_536) throw invalid();
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isSafeInteger(value) && Number.isInteger(value)) throw invalid();
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (value.length > 1024) throw invalid();
    return `[${value.map((child) => canonicalJson(child, depth + 1)).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > 256) throw invalid();
    entries.sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
    return `{${entries.map(([key, child]) => `${JSON.stringify(key)}:${canonicalJson(child, depth + 1)}`).join(",")}}`;
  }
  throw invalid();
}


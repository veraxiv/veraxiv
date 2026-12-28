import { rejectDuplicateJsonKeys } from "./strict-json.js";
export type ActionHistoryPosition = Readonly<{
  schema_version: "1.0";
  tenantId: string;
  actionId: string;
  head: number;
  before: number | null;
  expiresAt: string;
}>;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const invalid = () => new Error("INVALID_ACTION_HISTORY_CURSOR");
function checked(
  value: unknown,
  tenant: string,
  action: string,
  now: string,
): ActionHistoryPosition {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw invalid();
  const p = value as Record<string, unknown>;
  if (
    Object.keys(p).sort().join(",") !==
      "actionId,before,expiresAt,head,schema_version,tenantId" ||
    p.schema_version !== "1.0" ||
    p.tenantId !== tenant ||
    p.actionId !== action ||
    !id.test(tenant) ||
    !id.test(action) ||
    !Number.isSafeInteger(p.head) ||
    (p.head as number) < 1 ||
    (p.before !== null &&
      (!Number.isSafeInteger(p.before) ||
        (p.before as number) < 1 ||
        (p.before as number) > (p.head as number))) ||
    typeof p.expiresAt !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(p.expiresAt) ||
    !Number.isFinite(Date.parse(now)) ||
    !Number.isFinite(Date.parse(p.expiresAt)) ||
    Date.parse(p.expiresAt) <= Date.parse(now) ||
    Date.parse(p.expiresAt) > Date.parse(now) + 300000
  )
    throw invalid();
  return Object.freeze({ ...p }) as ActionHistoryPosition;
}
export function actionHistoryStart(
  tenantId: string,
  actionId: string,
  head: number,
  now: string,
) {
  return checked(
    {
      schema_version: "1.0",
      tenantId,
      actionId,
      head,
      before: null,
      expiresAt: new Date(Date.parse(now) + 300000).toISOString(),
    },
    tenantId,
    actionId,
    now,
  );
}
export function actionHistoryDecode(
  cursor: string,
  tenant: string,
  action: string,
  now: string,
) {
  try {
    if (
      cursor.length > 2048 ||
      !cursor.length ||
      !/^[A-Za-z0-9_-]+$/.test(cursor)
    )
      throw invalid();
    const bytes = Buffer.from(cursor, "base64url");
    if (bytes.toString("base64url") !== cursor) throw invalid();
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    rejectDuplicateJsonKeys(text);
    return checked(JSON.parse(text), tenant, action, now);
  } catch {
    throw invalid();
  }
}
export function actionHistoryNext(
  position: ActionHistoryPosition,
  version: number,
) {
  if (
    !Number.isSafeInteger(version) ||
    version < 1 ||
    version > position.head ||
    (position.before !== null && version >= position.before)
  )
    throw invalid();
  return Buffer.from(JSON.stringify({ ...position, before: version })).toString(
    "base64url",
  );
}

import { queryGateway } from "./identity-transport.js";
import { rejectDuplicateJsonKeys } from "./strict-json.js";
const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const digest = /^sha256:[0-9a-f]{64}$/;
export type NativeDeliveryContext = Readonly<{
    schema_version: "1.0";
    tenant_id: string;
    action_id: string;
    reviewer_principal_id: string;
    reviewer_version: number;
    action_digest: string;
    decision_context_digest: string;
    basis_decision_digest: string;
    policy_bundle_digest: string;
    activation_generation: number;
    prepared_at: string;
    valid_until: string;
    verification: "NATIVE_CURRENT_REVIEW_CONTEXT_VERIFIED";
    authorization: "NONE";
}>;
const unavailable = () => new Error("NATIVE_NOTIFICATION_CONTEXT_UNAVAILABLE");
/** Private native read: original bearer is supplied by trusted workload proof
 * acquisition. No human actor, provider credential or body tenant is created. */
export async function readNativeDeliveryContext(socket: string, assertion: string, tenant: string, action: string, reviewer: string, clock = () => Date.now()): Promise<NativeDeliveryContext> {
    if (!identifier.test(tenant) || !identifier.test(action) || !identifier.test(reviewer) || (!socket.startsWith("/") || Buffer.byteLength(socket) > 100 || /[\0\r\n]/.test(socket)) || !/^[A-Za-z0-9._~-]{1,16384}$/.test(assertion))
        throw unavailable();
    const body = Buffer.from(JSON.stringify({ schema_version: "1.0", reviewer_principal_id: reviewer }));
    const frame = Buffer.concat([Buffer.from(`POST /v1/actions/${action}/approval-delivery-context HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: Bearer ${assertion}\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`), body]);
    try {
        const response = await queryGateway(socket, frame, 30);
        if (response.length > 16384)
            throw unavailable();
        const end = response.indexOf("\r\n\r\n");
        if (end < 0 || end > 4096)
            throw unavailable();
        const headers = response.subarray(0, end).toString("latin1").split("\r\n"), lengths = headers.filter(line => /^content-length:/i.test(line));
        if (!/^HTTP\/1\.[01] 200(?: |$)/.test(headers[0] ?? "") || lengths.length !== 1 || headers.some(line => /^transfer-encoding:/i.test(line)))
            throw unavailable();
        const match = /^content-length:\s*(0|[1-9][0-9]*)\s*$/i.exec(lengths[0] ?? ""), payload = response.subarray(end + 4);
        if (!match || Number(match[1]) !== payload.length)
            throw unavailable();
        const text = new TextDecoder("utf-8", { fatal: true }).decode(payload);
        rejectDuplicateJsonKeys(text);
        const value: unknown = JSON.parse(text);
        if (!value || typeof value !== "object" || Array.isArray(value))
            throw unavailable();
        const v = value as Record<string, unknown>;
        if (Object.keys(v).sort().join(",") !== "action_digest,action_id,activation_generation,authorization,basis_decision_digest,decision_context_digest,policy_bundle_digest,prepared_at,reviewer_principal_id,reviewer_version,schema_version,tenant_id,valid_until,verification"
            || v.schema_version !== "1.0" || v.tenant_id !== tenant || v.action_id !== action || v.reviewer_principal_id !== reviewer || v.verification !== "NATIVE_CURRENT_REVIEW_CONTEXT_VERIFIED" || v.authorization !== "NONE"
            || !Number.isSafeInteger(v.reviewer_version) || (v.reviewer_version as number) < 1 || !Number.isSafeInteger(v.activation_generation) || (v.activation_generation as number) < 1
            || ["action_digest", "basis_decision_digest", "decision_context_digest", "policy_bundle_digest"].some(key => typeof v[key] !== "string" || !digest.test(v[key] as string))
            || typeof v.prepared_at !== "string" || typeof v.valid_until !== "string")
            throw unavailable();
        const now = clock(), prepared = Date.parse(v.prepared_at), until = Date.parse(v.valid_until);
        if (!Number.isSafeInteger(now) || !Number.isFinite(prepared) || !Number.isFinite(until) || prepared > now || prepared < now - 30000 || until <= now || until > prepared + 30000)
            throw unavailable();
        return Object.freeze(v) as NativeDeliveryContext;
    }
    catch {
        throw unavailable();
    }
    finally {
        frame.fill(0);
        body.fill(0);
    }
}

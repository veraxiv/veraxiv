import { readOwnerPrivateBytes } from "./owner-private-configuration.js";
import { rejectDuplicateJsonKeys } from "./strict-json.js";
import { TeamsReviewDelivery } from "./teams-review-delivery.js";
export type TeamsInstallationPin = Readonly<{
    tenantId: string;
    teamsTenantId: string;
    appId: string;
    botId: string;
    conversationId: string;
    serviceURL: string;
    consoleURL: string;
}>;
function object(bytes: Buffer): Record<string, unknown> {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    rejectDuplicateJsonKeys(text);
    const value: unknown = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value))
        throw new Error("INVALID_PRIVATE_OBJECT");
    return value as Record<string, unknown>;
}
/** Operator provisioned private profile. The caller must supply pins from an
 * authorized current installation, not request-body claims. This loader does
 * not acquire OAuth tokens, authorize installation or schedule notifications. */
export function loadTeamsReviewDelivery(path: string, expected: TeamsInstallationPin, transport: typeof fetch = fetch, clock?: () => number): TeamsReviewDelivery {
    let profile: Buffer | undefined, credential: Buffer | undefined, token: Buffer | undefined, secret: Buffer | undefined;
    try {
        profile = readOwnerPrivateBytes(path, 8192);
        const p = object(profile);
        if (Object.keys(p).sort().join(",") !== "access_token_file,action_secret_file,app_id,bot_id,console_url,conversation_id,schema_version,service_url,teams_tenant_id,tenant_id"
            || p.schema_version !== "1.0" || p.tenant_id !== expected.tenantId || p.teams_tenant_id !== expected.teamsTenantId || p.app_id !== expected.appId
            || p.bot_id !== expected.botId || p.conversation_id !== expected.conversationId || p.service_url !== expected.serviceURL || p.console_url !== expected.consoleURL
            || typeof p.access_token_file !== "string" || typeof p.action_secret_file !== "string" || new Set([path, p.access_token_file, p.action_secret_file]).size !== 3)
            throw new Error("INVALID_PRIVATE_PROFILE");
        credential = readOwnerPrivateBytes(p.access_token_file, 12288);
        const c = object(credential);
        if (Object.keys(c).sort().join(",") !== "access_token,app_id,expires_at,schema_version,teams_tenant_id" || c.schema_version !== "1.0"
            || c.app_id !== expected.appId || c.teams_tenant_id !== expected.teamsTenantId || typeof c.access_token !== "string" || !Number.isSafeInteger(c.expires_at))
            throw new Error("INVALID_PRIVATE_CREDENTIAL");
        token = Buffer.from(c.access_token, "utf8");
        secret = readOwnerPrivateBytes(p.action_secret_file, 128);
        return new TeamsReviewDelivery({ ...expected, accessToken: token, tokenExpiresAt: c.expires_at as number, actionSecret: secret }, transport, clock);
    }
    catch {
        throw new Error("TEAMS_PRIVATE_CONFIGURATION_UNAVAILABLE");
    }
    finally {
        profile?.fill(0);
        credential?.fill(0);
        token?.fill(0);
        secret?.fill(0);
    }
}

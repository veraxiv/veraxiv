import { buildTeamsApprovalCard, signReviewActionToken, validActionClaims, type ReviewActionClaims } from "./approval-integrations.js";
import { rejectDuplicateJsonKeys } from "./strict-json.js";
import {teamsReviewReference} from './teams-review-reference.js';
export type TeamsDeliveryConfiguration = Readonly<{
    tenantId: string;
    teamsTenantId: string;
    appId: string;
    botId: string;
    conversationId: string;
    serviceURL: string;
    consoleURL: string;
    accessToken: Uint8Array;
    tokenExpiresAt: number;
    actionSecret: Uint8Array;
}>;
export type TeamsDeliveryResult = Readonly<{
    status: "SENT";
    conversationId: string;
    messageId: string;
    approvalAuthority: "NONE";
}> | Readonly<{
    status: "REJECTED" | "OUTCOME_UNKNOWN";
    approvalAuthority: "NONE";
}>;
const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const unavailable = () => new Error("TEAMS_DELIVERY_UNAVAILABLE");
const result = (status: "REJECTED" | "OUTCOME_UNKNOWN"): TeamsDeliveryResult => Object.freeze({ status, approvalAuthority: "NONE" });
/** Private credential boundary for an installed conversation. Native current
 * context, reviewer eligibility and installation generation must be prepared
 * before calling this transport. A sent card grants no authority. */
export class TeamsReviewDelivery {
    #token: string;
    #secret: Buffer;
    #pins: Readonly<Omit<TeamsDeliveryConfiguration, "accessToken" | "actionSecret">>;
    #stop = new AbortController();
    constructor(config: TeamsDeliveryConfiguration, private readonly transport: typeof fetch = fetch, private readonly clock = () => Math.floor(Date.now() / 1000)) {
        const invalid = () => new Error("TEAMS_DELIVERY_CONFIGURATION_INVALID");
        let consoleURL: URL, serviceURL: URL;
        try {
            consoleURL = new URL(config.consoleURL);
            serviceURL = new URL(config.serviceURL);
        }
        catch {
            throw invalid();
        }
        const now = clock();
        if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(config.tenantId) || !guid.test(config.teamsTenantId) || !guid.test(config.appId)
            || config.botId !== `28:${config.appId}` || !/^[A-Za-z0-9][A-Za-z0-9._:@;=+,\-]{0,1023}$/.test(config.conversationId)
            || !["https://smba.trafficmanager.net/teams", "https://smba.trafficmanager.net/teams/"].includes(config.serviceURL)
            || serviceURL.origin !== "https://smba.trafficmanager.net" || consoleURL.protocol !== "https:" || consoleURL.username || consoleURL.password || consoleURL.search || consoleURL.hash
            || !(config.accessToken instanceof Uint8Array) || config.accessToken.length < 16 || config.accessToken.length > 8192
            || !(config.actionSecret instanceof Uint8Array) || config.actionSecret.length < 32 || config.actionSecret.length > 128
            || !Number.isSafeInteger(now) || !Number.isSafeInteger(config.tokenExpiresAt) || config.tokenExpiresAt <= now || config.tokenExpiresAt > now + 86400)
            throw invalid();
        try {
            this.#token = new TextDecoder("utf-8", { fatal: true }).decode(config.accessToken);
        }
        catch {
            throw invalid();
        }
        if (!/^[A-Za-z0-9._~\-]{16,8192}$/.test(this.#token))
            throw invalid();
        this.#secret = Buffer.from(config.actionSecret);
        this.#pins = Object.freeze({ tenantId: config.tenantId, teamsTenantId: config.teamsTenantId, appId: config.appId, botId: config.botId, conversationId: config.conversationId, serviceURL: "https://smba.trafficmanager.net/teams/", consoleURL: consoleURL.href, tokenExpiresAt: config.tokenExpiresAt });
    }
    async send(input: ReviewActionClaims): Promise<TeamsDeliveryResult> {
        if (this.#stop.signal.aborted)
            throw unavailable();
        const claims = Object.freeze({ ...input }), now = this.clock();
        if (!validActionClaims(claims, "teams") || claims.tenant_id !== this.#pins.tenantId
            || !Number.isSafeInteger(now) || claims.expires_at <= now || claims.expires_at > now + 300 || this.#pins.tokenExpiresAt <= now)
            throw new Error("TEAMS_DELIVERY_CONTEXT_INVALID");
        if(claims.schema_version==='1.3'){
            const {tokenExpiresAt:_,...destination}=this.#pins;
            if(claims.installation_id!==teamsReviewReference(destination)||claims.teams_tenant_id!==destination.teamsTenantId
              ||claims.teams_app_id!==destination.appId||claims.conversation_id!==destination.conversationId||claims.service_url!==destination.serviceURL)
                throw new Error('TEAMS_DELIVERY_CONTEXT_INVALID');
        }else if(claims.installation_id!==this.#pins.teamsTenantId)throw new Error('TEAMS_DELIVERY_CONTEXT_INVALID');
        const card = buildTeamsApprovalCard({ actionId: claims.action_id, actionDigest: claims.action_digest, consoleURL: this.#pins.consoleURL, tenantId:this.#pins.tenantId, reviewToken: signReviewActionToken(this.#secret, claims) });
        const signal = AbortSignal.any([this.#stop.signal, AbortSignal.timeout(8000)]);
        try {
            const response = await this.transport(this.#pins.serviceURL + "v3/conversations/" + encodeURIComponent(this.#pins.conversationId) + "/activities", {
                method: "POST", redirect: "error", signal, headers: { Authorization: `Bearer ${this.#token}`, "Content-Type": "application/json; charset=utf-8" },
                body: JSON.stringify({ type: "message", channelId: "msteams", from: { id: this.#pins.botId }, conversation: { id: this.#pins.conversationId, tenantId: this.#pins.teamsTenantId }, channelData: { tenant: { id: this.#pins.teamsTenantId } }, text: `Veraxiv review required for ${claims.action_id}`, attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: card }] })
            });
            if ([400, 401, 403, 404, 410, 429].includes(response.status)) {
                await response.body?.cancel();
                return result("REJECTED");
            }
            if (![200, 201].includes(response.status) || !response.body || !/^application\/json(?:;|$)/i.test(response.headers.get("content-type") ?? "")) {
                await response.body?.cancel();
                return result("OUTCOME_UNKNOWN");
            }
            const reader = response.body.getReader(), chunks: Uint8Array[] = [];
            let size = 0;
            const abort = () => { void reader.cancel().catch(() => { }); };
            signal.addEventListener("abort", abort, { once: true });
            try {
                for (;;) {
                    if (signal.aborted)
                        throw unavailable();
                    const part = await reader.read();
                    if (part.done)
                        break;
                    size += part.value.length;
                    if (size > 32768) {
                        await reader.cancel();
                        throw unavailable();
                    }
                    chunks.push(part.value);
                }
            }
            finally {
                signal.removeEventListener("abort", abort);
                reader.releaseLock();
            }
            const raw = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
            rejectDuplicateJsonKeys(raw);
            const value: unknown = JSON.parse(raw);
            if (signal.aborted || !Number.isSafeInteger(this.clock()) || this.clock() >= claims.expires_at || this.clock() >= this.#pins.tokenExpiresAt
                || !value || typeof value !== "object" || Array.isArray(value) || typeof (value as Record<string, unknown>).id !== "string"
                || !/^[A-Za-z0-9][A-Za-z0-9._:@;=+,\-]{0,255}$/.test((value as {
                    id: string;
                }).id))
                return result("OUTCOME_UNKNOWN");
            return Object.freeze({ status: "SENT", conversationId: this.#pins.conversationId, messageId: (value as {
                    id: string;
                }).id, approvalAuthority: "NONE" });
        }
        catch {
            return result("OUTCOME_UNKNOWN");
        }
    }
    dispose() { this.#stop.abort(); this.#secret.fill(0); this.#token = ""; }
}

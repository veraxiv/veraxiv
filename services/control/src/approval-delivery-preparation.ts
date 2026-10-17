import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import { canonicalJson } from "./decision-inventory.js";
import { validActionClaims } from "./approval-integrations.js";
import { readNativeDeliveryContext } from "./approval-delivery-native.js";
import { loadSlackReviewDelivery } from "./slack-review-configuration.js";
import type { ApprovalDeliveryLease, ApprovalDeliveryInstallation } from "./approval-delivery-store.js";
import type { VerifiedApprovalDeliveryPreparation } from "./approval-delivery-worker.js";
export type OriginalDeliveryAssertionSource = Readonly<{
    binary: string;
    socketPath: string;
    peerUid: number;
    socketGid: number;
}>;
export type PrivateSlackDeliveryProfile = Readonly<{
    tenantId: string;
    installationId: string;
    reviewerPrincipalId: string;
    profilePath: string;
    consoleURL: string;
}>;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const unavailable = () => new Error("APPROVAL_DELIVERY_PREPARATION_UNAVAILABLE");
function validSource(source: OriginalDeliveryAssertionSource): boolean { return typeof source.binary === "string" && typeof source.socketPath === "string" && isAbsolute(source.binary) && source.binary.length <= 4096 && !/[\0\r\n]/.test(source.binary) && isAbsolute(source.socketPath) && Buffer.byteLength(source.socketPath) <= 100 && !/[\0\r\n]/.test(source.socketPath) && Number.isSafeInteger(source.peerUid) && source.peerUid > 0 && source.peerUid <= 4294967295 && Number.isSafeInteger(source.socketGid) && source.socketGid > 0 && source.socketGid <= 4294967295; }
/** Fetches original bytes through the existing checked native broker client.
 * No subject selector or unsigned/local replacement assertion is constructed. */
export function originalDeliveryAssertion(source: OriginalDeliveryAssertionSource): Promise<string> {
    if (!validSource(source))
        return Promise.reject(unavailable());
    return new Promise((resolve, reject) => {
        const child = spawn(source.binary, [source.socketPath, String(source.peerUid), String(source.socketGid)], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
        const chunks: Buffer[] = [];
        let size = 0, settled = false;
        const finish = () => { settled = true; clearTimeout(timer); for (const bytes of chunks)
            bytes.fill(0); };
        const fail = () => { if (settled)
            return; finish(); child.kill("SIGKILL"); reject(unavailable()); };
        const timer = setTimeout(fail, 14000);
        child.once("error", fail);
        child.stderr.resume();
        child.stdout.on("data", (part: Buffer) => { if (settled)
            return; size += part.length; if (size > 16384)
            return fail(); chunks.push(Buffer.from(part)); });
        child.once("close", code => { if (settled)
            return; let bytes: Buffer | undefined; try {
            if (code !== 0 || size === 0)
                throw unavailable();
            bytes = Buffer.concat(chunks);
            const token = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
            if (!/^[A-Za-z0-9._-]{1,16384}$/.test(token) || token.split('.').length !== 3)
                throw unavailable();
            finish();
            resolve(token);
        }
        catch {
            fail();
        }
        finally {
            bytes?.fill(0);
        } });
    });
}
/** Concrete private preparation, still inactive until protected installation
 * and native-context scheduling configure it. No fabricated human actor. */
export class NativeSlackDeliveryPreparation implements VerifiedApprovalDeliveryPreparation {
    #profiles: ReadonlyMap<string, PrivateSlackDeliveryProfile>;
    #source: OriginalDeliveryAssertionSource;
    #repository: {
        currentInstallation(lease: ApprovalDeliveryLease): Promise<ApprovalDeliveryInstallation | null>;
        reviewerGeneration(tenantId: string, teamId: string, reviewer: string): Promise<number | null>;
    };
    #gatewaySocket: string;
    #transport: typeof fetch;
    #clock: () => number;
    constructor(repository: {
        currentInstallation(lease: ApprovalDeliveryLease): Promise<ApprovalDeliveryInstallation | null>;
        reviewerGeneration(tenantId: string, teamId: string, reviewer: string): Promise<number | null>;
    }, profiles: readonly PrivateSlackDeliveryProfile[], source: OriginalDeliveryAssertionSource, gatewaySocket: string, transport: typeof fetch = fetch, clock = () => Date.now()) {
        if (!validSource(source) || !isAbsolute(gatewaySocket) || /[\0\r\n]/.test(gatewaySocket) || Buffer.byteLength(gatewaySocket) > 100 || profiles.length < 1 || profiles.length > 100)
            throw unavailable();
        const values = new Map<string, PrivateSlackDeliveryProfile>();
        for (const profile of profiles) {
            if (!id.test(profile.tenantId) || !id.test(profile.installationId) || !id.test(profile.reviewerPrincipalId) || !isAbsolute(profile.profilePath) || values.has(profile.tenantId + '\0' + profile.installationId))
                throw unavailable();
            let url: URL;
            try {
                url = new URL(profile.consoleURL);
            }
            catch {
                throw unavailable();
            }
            if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash)
                throw unavailable();
            values.set(profile.tenantId + '\0' + profile.installationId, Object.freeze({ ...profile }));
        }
        this.#repository = repository;
        this.#gatewaySocket = gatewaySocket;
        this.#transport = transport;
        this.#clock = clock;
        this.#profiles = values;
        this.#source = Object.freeze({ ...source });
    }
    async prepare(input: ApprovalDeliveryLease) {
        const claims = Object.freeze({ ...input.claims }), lease = Object.freeze({ ...input, claims });
        if (!validActionClaims(claims, "slack") || claims.tenant_id !== lease.tenantId || claims.disposition !== "APPROVED" || !Number.isSafeInteger(this.#clock()) || claims.expires_at * 1000 <= this.#clock())
            throw unavailable();
        const profile = this.#profiles.get(lease.tenantId + '\0' + lease.installationId);
        if (!profile || claims.schema_version!=='1.0'&&claims.reviewer_principal_id!==profile.reviewerPrincipalId)
            throw unavailable();
        const installation = await this.#repository.currentInstallation(lease);
        if (!installation || installation.provider !== "slack" || installation.tenantId !== lease.tenantId || installation.installationId !== lease.installationId || installation.generation !== lease.installationGeneration || installation.teamId !== claims.installation_id)
            throw unavailable();
        const generation = await this.#repository.reviewerGeneration(lease.tenantId, installation.teamId, profile.reviewerPrincipalId);
        if (claims.schema_version === '1.2' ? generation !== claims.binding_generation : generation !== null)
            throw unavailable();
        const assertion = await originalDeliveryAssertion(this.#source);
        const native = await readNativeDeliveryContext(this.#gatewaySocket, assertion, lease.tenantId, claims.action_id, profile.reviewerPrincipalId, this.#clock);
        if (native.action_digest !== claims.action_digest || native.decision_context_digest !== claims.decision_context_digest || claims.expires_at * 1000 > Date.parse(native.valid_until))
            throw unavailable();
        const sender = loadSlackReviewDelivery(profile.profilePath, { tenantId: installation.tenantId, teamId: installation.teamId, channelId: installation.channelId, botId: installation.botId, consoleURL: profile.consoleURL }, this.#transport, () => Math.floor(this.#clock() / 1000));
        const expected = canonicalJson(claims);
        let used = false, disposed = false;
        return Object.freeze({
            send: async (current: ApprovalDeliveryLease["claims"]) => { if (used || disposed || canonicalJson(current) !== expected)
                throw unavailable(); used = true; if (this.#clock() >= Math.min(Date.parse(native.valid_until), claims.expires_at * 1000))
                return Object.freeze({ status: "REJECTED" as const, approvalAuthority: "NONE" as const }); return sender.send(claims); },
            dispose: () => { disposed = true; sender.dispose(); }
        });
    }
}

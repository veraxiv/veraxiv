import { randomBytes } from 'node:crypto';
import { NativeSlackDesiredSettings, type PrivateSlackSettingsProfile } from './approval-delivery-settings.js';
import { originalDeliveryAssertion, type OriginalDeliveryAssertionSource } from './approval-delivery-preparation.js';
import { readNativeDeliveryContext } from './approval-delivery-native.js';
import type { ApprovalDeliveryInstallation } from './approval-delivery-store.js';
import type { ReviewActionClaims } from './approval-integrations.js';
type Repository = {
    installationForScheduling(tenantId: string, installationId: string): Promise<ApprovalDeliveryInstallation | null>;
    reviewerGeneration(tenantId: string, teamId: string, reviewer: string): Promise<number | null>;
    enqueue(installationId: string, generation: number, claims: ReviewActionClaims): Promise<string>;
};
const unavailable = () => new Error('APPROVAL_DELIVERY_SCHEDULING_UNAVAILABLE'), id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
/** Private internal scheduling only. Native settings/context derive the claims;
 * the resulting job grants no action authority and performs no provider call. */
export class NativeSlackReviewScheduler {
    #settings: NativeSlackDesiredSettings;
    #repository: Repository;
    #profile: Readonly<Pick<PrivateSlackSettingsProfile, 'tenantId' | 'installationId' | 'reviewerPrincipalId'>>;
    #proof: OriginalDeliveryAssertionSource;
    #gateway: string;
    #clock: () => number;
    constructor(repository: Repository, profile: PrivateSlackSettingsProfile, proof: OriginalDeliveryAssertionSource, identity: OriginalDeliveryAssertionSource, gatewaySocket: string, clock = () => Date.now()) {
        this.#settings = new NativeSlackDesiredSettings([profile], proof, identity);
        if (typeof gatewaySocket !== 'string' || !gatewaySocket.startsWith('/') || Buffer.byteLength(gatewaySocket) > 100 || /[\0\r\n]/.test(gatewaySocket) || typeof clock !== 'function')
            throw unavailable();
        this.#repository = repository;
        this.#profile = Object.freeze({ tenantId: profile.tenantId, installationId: profile.installationId, reviewerPrincipalId: profile.reviewerPrincipalId });
        this.#proof = Object.freeze({ ...proof });
        this.#gateway = gatewaySocket;
        this.#clock = clock;
    }
    async enqueue(actionId: string): Promise<string> {
        try {
            if (typeof actionId !== 'string' || !id.test(actionId))
                throw unavailable();
            const p = this.#profile, candidate = await this.#repository.installationForScheduling(p.tenantId, p.installationId), installation = candidate ? Object.freeze({ ...candidate }) : null;
            if (!installation || installation.tenantId !== p.tenantId || installation.installationId !== p.installationId)
                throw unavailable();
            await this.#settings.resolve(installation);
            const context = await readNativeDeliveryContext(this.#gateway, await originalDeliveryAssertion(this.#proof), p.tenantId, actionId, p.reviewerPrincipalId, this.#clock);
            const now = this.#clock(), expires = Math.floor(Date.parse(context.valid_until) / 1000);
            if (!Number.isSafeInteger(now) || !Number.isSafeInteger(expires) || expires * 1000 - now < 2000)
                throw unavailable();
            const generation = await this.#repository.reviewerGeneration(p.tenantId, installation.teamId, context.reviewer_principal_id);
            if (generation !== null && (!Number.isSafeInteger(generation) || generation < 1))
                throw unavailable();
            const version = generation === null ? { schema_version: '1.1' as const } : { schema_version: '1.2' as const, binding_generation: generation };
            const claims: ReviewActionClaims = Object.freeze({ ...version, reviewer_principal_id:context.reviewer_principal_id, provider: 'slack', installation_id: installation.teamId, tenant_id: context.tenant_id, action_id: context.action_id, action_digest: context.action_digest, decision_context_digest: context.decision_context_digest, disposition: 'APPROVED', expires_at: expires, nonce: randomBytes(32).toString('base64url') });
            return await this.#repository.enqueue(installation.installationId, installation.generation, claims);
        }
        catch {
            throw unavailable();
        }
    }
}

import { spawn } from 'node:child_process';
import { isAbsolute } from 'node:path';
import { canonicalJson } from './decision-inventory.js';
import { rejectDuplicateJsonKeys } from './strict-json.js';
import { verifyRuntimeConfiguration } from './runtime-configuration-native.js';
import { slackReviewReference } from './slack-review-configuration.js';
import { NativeSlackDeliveryPreparation, originalDeliveryAssertion, type OriginalDeliveryAssertionSource } from './approval-delivery-preparation.js';
import type { ApprovalDeliveryInstallation, ApprovalDeliveryLease } from './approval-delivery-store.js';
import type { VerifiedApprovalDeliveryPreparation } from './approval-delivery-worker.js';
export type PrivateSlackSettingsProfile = Readonly<{
    tenantId: string;
    installationId: string;
    profileId: string;
    profileDigest: string;
    runtimeIdentity: string;
    reviewerPrincipalId: string;
    consoleURL: string;
    credentialProfiles: Readonly<Record<string, string>>;
}>;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, digest = /^sha256:[a-f0-9]{64}$/;
const unavailable = () => new Error('APPROVAL_DELIVERY_SETTINGS_UNAVAILABLE');
function sourceValid(s: OriginalDeliveryAssertionSource) { return s && typeof s === 'object' && typeof s.binary === 'string' && isAbsolute(s.binary) && s.binary.length <= 4096 && !/[\0\r\n]/.test(s.binary) && typeof s.socketPath === 'string' && isAbsolute(s.socketPath) && Buffer.byteLength(s.socketPath) <= 100 && !/[\0\r\n]/.test(s.socketPath) && Number.isSafeInteger(s.peerUid) && s.peerUid > 0 && s.peerUid <= 4294967295 && Number.isSafeInteger(s.socketGid) && s.socketGid > 0 && s.socketGid <= 4294967295; }
function object(v: unknown): v is Record<string, unknown> { return !!v && typeof v === 'object' && !Array.isArray(v); }
async function configurationOperation(source: OriginalDeliveryAssertionSource, proof: string, operation: 'read-runtime-configuration' | 'acknowledge-runtime-configuration', body: Record<string, unknown>) {
    const input = Buffer.from('Authorization: Bearer ' + proof + '\n' + JSON.stringify({ schema_version: '1.0', operation, body }));
    try {
        return await new Promise<Record<string, unknown>>((resolve, reject) => {
            const child = spawn(source.binary, [source.socketPath, String(source.peerUid), String(source.socketGid)], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
            const chunks: Buffer[] = [];
            let size = 0, settled = false;
            const clear = () => {
                settled = true;
                clearTimeout(timer);
                for (const b of chunks)
                    b.fill(0);
            };
            const fail = () => {
                if (settled)
                    return;
                clear();
                child.kill('SIGKILL');
                reject(unavailable());
            };
            const timer = setTimeout(fail, 14000);
            child.once('error', fail);
            child.stdin.once('error', fail);
            child.stderr.resume();
            child.stdout.on('data', (part: Buffer) => {
                if (settled)
                    return;
                size += part.length;
                if (size > 65536)
                    return fail();
                chunks.push(Buffer.from(part));
            });
            child.once('close', code => {
                if (settled)
                    return;
                let bytes: Buffer | undefined;
                try {
                    if (code !== 0 || !size)
                        throw unavailable();
                    bytes = Buffer.concat(chunks);
                    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
                    rejectDuplicateJsonKeys(text);
                    const response: unknown = JSON.parse(text);
                    if (!object(response) || Object.keys(response).sort().join(',') !== 'data,status' || response.status !== 200 || !object(response.data))
                        throw unavailable();
                    clear();
                    resolve(response.data);
                }
                catch {
                    fail();
                }
                finally {
                    bytes?.fill(0);
                }
            });
            child.stdin.end(input);
        });
    }
    finally {
        input.fill(0);
    }
}
/** Shared bounded read protocol. It cannot submit a desired configuration or
 * select an operation from a request body. Original proof remains mandatory. */
export async function readDeliveryRuntimeConfiguration(source:OriginalDeliveryAssertionSource,proof:string,profileId:string){
    if(!sourceValid(source)||!id.test(profileId)||typeof proof!=='string'||!/^[A-Za-z0-9._-]{1,16384}$/.test(proof)||proof.split('.').length!==3)
        throw unavailable();
    return configurationOperation(source,proof,'read-runtime-configuration',{profile_id:profileId});
}
export type LoadedSlackConfigurationObservation = Readonly<{
    tenantId: string;
    profileId: string;
    runtimeIdentity: string;
    revision: number;
    witnessDigest: string;
    status: 'APPLIED' | 'REJECTED';
    reasonCode: 'NONE' | 'CREDENTIAL_UNAVAILABLE';
}>;
export type LoadedSlackConfigurationObserver = (observation: LoadedSlackConfigurationObservation) => Promise<void>;
export type LoadedRuntimeConfigurationObservation = LoadedSlackConfigurationObservation;
export type LoadedRuntimeConfigurationObserver = LoadedSlackConfigurationObserver;
/** Original native instance observation only, never provider health/authority. */
export async function acknowledgeSlackConfiguration(observation: LoadedSlackConfigurationObservation, proof: OriginalDeliveryAssertionSource, identity: OriginalDeliveryAssertionSource, clock = () => Date.now()): Promise<void> {
    try {
        const o = Object.freeze({ ...observation });
        if (Object.keys(o).sort().join(',') !== 'profileId,reasonCode,revision,runtimeIdentity,status,tenantId,witnessDigest' || !sourceValid(proof) || !sourceValid(identity)
            || [o.tenantId, o.profileId, o.runtimeIdentity].some(v => typeof v !== 'string' || !id.test(v)) || !Number.isSafeInteger(o.revision) || o.revision < 1 || !digest.test(o.witnessDigest)
            || !((o.status === 'APPLIED' && o.reasonCode === 'NONE') || (o.status === 'REJECTED' && o.reasonCode === 'CREDENTIAL_UNAVAILABLE')))
            throw unavailable();
        const data = await configurationOperation(identity, await originalDeliveryAssertion(proof), 'acknowledge-runtime-configuration', { profile_id: o.profileId, revision: o.revision, witness_digest: o.witnessDigest, status: o.status, reason_code: o.reasonCode });
        if (Object.keys(data).sort().join(',') !== 'instance_id,observed_at,principal_id,profile_id,reason_code,revision,schema_version,status,tenant_id,valid_until,witness_digest' || data.schema_version !== '1.0'
            || data.tenant_id !== o.tenantId || data.profile_id !== o.profileId || data.principal_id !== o.runtimeIdentity || typeof data.instance_id !== 'string' || !id.test(data.instance_id)
            || data.revision !== o.revision || data.witness_digest !== o.witnessDigest || data.status !== o.status || data.reason_code !== o.reasonCode || typeof data.observed_at !== 'string' || typeof data.valid_until !== 'string')
            throw unavailable();
        const now = clock(), at = Date.parse(data.observed_at), until = Date.parse(data.valid_until);
        if (!Number.isSafeInteger(now) || !Number.isFinite(at) || !Number.isFinite(until) || at > now || at < now - 30000 || until <= now || until > at + 300000)
            throw unavailable();
    }
    catch {
        throw new Error('APPROVAL_DELIVERY_OBSERVATION_UNAVAILABLE');
    }
}
/** Resolves only public desired metadata and a private file selector. The native
 * identity server and signature verifier are both mandatory; no row-only fallback. */
export const acknowledgeRuntimeConfiguration = acknowledgeSlackConfiguration;
export class NativeSlackDesiredSettings {
    #profiles: ReadonlyMap<string, PrivateSlackSettingsProfile>;
    #proof: OriginalDeliveryAssertionSource;
    #identity: OriginalDeliveryAssertionSource;
    constructor(profiles: readonly PrivateSlackSettingsProfile[], proof: OriginalDeliveryAssertionSource, identity: OriginalDeliveryAssertionSource) {
        if (!sourceValid(proof) || !sourceValid(identity) || !Array.isArray(profiles) || profiles.length < 1 || profiles.length > 100)
            throw unavailable();
        const map = new Map<string, PrivateSlackSettingsProfile>();
        for (const p of profiles as readonly PrivateSlackSettingsProfile[]) {
            if (!p || typeof p !== 'object' || Array.isArray(p) || Object.keys(p).sort().join(',') !== 'consoleURL,credentialProfiles,installationId,profileDigest,profileId,reviewerPrincipalId,runtimeIdentity,tenantId'
                || [p.tenantId, p.installationId, p.profileId, p.runtimeIdentity, p.reviewerPrincipalId].some(v => typeof v !== 'string' || !id.test(v)) || typeof p.profileDigest !== 'string' || !digest.test(p.profileDigest) || !object(p.credentialProfiles))
                throw unavailable();
            const entries = Object.entries(p.credentialProfiles);
            if (entries.length < 1 || entries.length > 32 || entries.some(([key, path]) => !id.test(key) || typeof path !== 'string' || !isAbsolute(path) || path.length > 4096 || /[\0\r\n]/.test(path)))
                throw unavailable();
            let url: URL;
            try {
                url = new URL(p.consoleURL);
            }
            catch {
                throw unavailable();
            }
            if (url.href !== p.consoleURL || url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || p.consoleURL.length > 2048)
                throw unavailable();
            const key = p.tenantId + '\0' + p.installationId;
            if (map.has(key))
                throw unavailable();
            map.set(key, Object.freeze({ ...p, credentialProfiles: Object.freeze(Object.fromEntries(entries)) }));
        }
        this.#profiles = map;
        this.#proof = Object.freeze({ ...proof });
        this.#identity = Object.freeze({ ...identity });
    }
    async resolve(installation: ApprovalDeliveryInstallation) {
        try {
            installation = Object.freeze({ ...installation });
            const p = this.#profiles.get(installation.tenantId + '\0' + installation.installationId);
            if (!p || installation.provider !== 'slack' || !Number.isSafeInteger(installation.generation) || installation.generation < 2)
                throw unavailable();
            const target = slackReviewReference({ tenantId: installation.tenantId, teamId: installation.teamId, channelId: installation.channelId, botId: installation.botId, consoleURL: p.consoleURL });
            const data = await configurationOperation(this.#identity, await originalDeliveryAssertion(this.#proof), 'read-runtime-configuration', { profile_id: p.profileId });
            if (Object.keys(data).sort().join(',') !== 'desired_witness,instance_id,principal_id,profile_id,revision,schema_version,tenant_id,witness_digest'
                || data.schema_version !== '1.0' || data.tenant_id !== p.tenantId || data.profile_id !== p.profileId || data.principal_id !== p.runtimeIdentity || typeof data.instance_id !== 'string' || !id.test(data.instance_id)
                || !Number.isSafeInteger(data.revision) || (data.revision as number) < 1 || (data.revision as number) >= Number.MAX_SAFE_INTEGER || (data.revision as number) + 1 !== installation.generation || typeof data.witness_digest !== 'string' || !digest.test(data.witness_digest))
                throw unavailable();
            const facts = await verifyRuntimeConfiguration(p.tenantId, p.profileId, data.desired_witness), profile = facts.profile, configuration = facts.configuration;
            if (facts.witness_digest !== data.witness_digest || facts.profile_digest !== p.profileDigest || facts.revision !== data.revision || !object(profile) || !object(configuration)
                || profile.tenant_id !== p.tenantId || profile.profile_id !== p.profileId || profile.runtime_identity !== p.runtimeIdentity || profile.category !== 'APPROVAL_CHANNEL' || profile.implementation !== 'SLACK_APPROVAL_DELIVERY' || profile.managed_target_reference !== target
                || configuration.enabled !== true || configuration.model !== null || canonicalJson(configuration.target) !== canonicalJson({ managed_target_reference: target }) || typeof configuration.credential_reference !== 'string'
                || !Object.hasOwn(p.credentialProfiles, configuration.credential_reference))
                throw unavailable();
            return Object.freeze({ tenantId: p.tenantId, installationId: p.installationId, reviewerPrincipalId: p.reviewerPrincipalId, consoleURL: p.consoleURL, profilePath: p.credentialProfiles[configuration.credential_reference]!, profileId: p.profileId, runtimeIdentity: p.runtimeIdentity, revision: data.revision as number, witnessDigest: data.witness_digest as string });
        }
        catch {
            throw unavailable();
        }
    }
}
/** Required configured wrapper for future worker entry points. Every preparation
 * resolves the current signed credential selection, then rechecks native review. */
export class ConfiguredNativeSlackDeliveryPreparation implements VerifiedApprovalDeliveryPreparation {
    #settings: NativeSlackDesiredSettings;
    #source: OriginalDeliveryAssertionSource;
    #repository: {
        currentInstallation(lease: ApprovalDeliveryLease): Promise<ApprovalDeliveryInstallation | null>;
        reviewerGeneration(tenantId: string, teamId: string, reviewer: string): Promise<number | null>;
    };
    #gatewaySocket: string;
    #transport: typeof fetch;
    #clock: () => number;
    #observer: LoadedSlackConfigurationObserver | undefined;
    constructor(repository: {
        currentInstallation(lease: ApprovalDeliveryLease): Promise<ApprovalDeliveryInstallation | null>;
        reviewerGeneration(tenantId: string, teamId: string, reviewer: string): Promise<number | null>;
    }, profiles: readonly PrivateSlackSettingsProfile[], proof: OriginalDeliveryAssertionSource, identity: OriginalDeliveryAssertionSource, gatewaySocket: string, transport: typeof fetch = fetch, clock = () => Date.now(), observer?: LoadedSlackConfigurationObserver) {
        if (observer !== undefined && typeof observer !== 'function')
            throw unavailable();
        this.#observer = observer;
        this.#settings = new NativeSlackDesiredSettings(profiles, proof, identity);
        this.#source = Object.freeze({ ...proof });
        this.#repository = repository;
        this.#gatewaySocket = gatewaySocket;
        this.#transport = transport;
        this.#clock = clock;
    }
    async prepare(lease: ApprovalDeliveryLease) {
        lease = Object.freeze({ ...lease, claims: Object.freeze({ ...lease.claims }) });
        const candidate = await this.#repository.currentInstallation(lease);
        const installation = candidate ? Object.freeze({ ...candidate }) : null;
        if (!installation || installation.tenantId !== lease.tenantId || installation.installationId !== lease.installationId || installation.generation !== lease.installationGeneration)
            throw unavailable();
        const profile = await this.#settings.resolve(installation);
        const observation = (status: 'APPLIED' | 'REJECTED', reasonCode: 'NONE' | 'CREDENTIAL_UNAVAILABLE') => Object.freeze({ tenantId: profile.tenantId, profileId: profile.profileId, runtimeIdentity: profile.runtimeIdentity, revision: profile.revision, witnessDigest: profile.witnessDigest, status, reasonCode });
        let sender: Awaited<ReturnType<NativeSlackDeliveryPreparation['prepare']>>;
        try {
            sender = await new NativeSlackDeliveryPreparation(this.#repository, [profile], this.#source, this.#gatewaySocket, this.#transport, this.#clock).prepare(lease);
        }
        catch (error) {
            if (this.#observer && error instanceof Error && error.message === 'SLACK_PRIVATE_CONFIGURATION_UNAVAILABLE')
                await this.#observer(observation('REJECTED', 'CREDENTIAL_UNAVAILABLE'));
            throw error;
        }
        try {
            await this.#observer?.(observation('APPLIED', 'NONE'));
            return sender;
        }
        catch {
            sender.dispose();
            throw unavailable();
        }
    }
}

import { readOwnerPrivateBytes } from './owner-private-configuration.js';
import { rejectDuplicateJsonKeys } from './strict-json.js';
import { NativeSlackDesiredSettings, type PrivateSlackSettingsProfile } from './approval-delivery-settings.js';
import type { OriginalDeliveryAssertionSource } from './approval-delivery-preparation.js';
const unavailable = () => new Error('LOCAL_SLACK_DELIVERY_CONFIGURATION_UNAVAILABLE');
const proof: OriginalDeliveryAssertionSource = Object.freeze({ binary: '/usr/local/bin/veraxiv-assertion-query', socketPath: '/run/local-slack-issuer/issuer.sock', peerUid: 21008, socketGid: 21060 });
const identity: OriginalDeliveryAssertionSource = Object.freeze({ binary: '/usr/local/bin/veraxiv-runtime-configuration-query', socketPath: '/run/identity-workload/workload.sock', peerUid: 21001, socketGid: 21010 });
/** Fixed local custody contract. This reads configuration metadata, never a
 * provider token, signs no witness and creates no desired configuration. */
export function loadLocalSlackDeliveryConfiguration(path: string) {
    let bytes: Buffer | undefined;
    try {
        bytes = readOwnerPrivateBytes(path, 32768);
        const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        rejectDuplicateJsonKeys(text);
        const value: unknown = JSON.parse(text);
        if (!value || typeof value !== 'object' || Array.isArray(value))
            throw unavailable();
        const v = value as Record<string, unknown>;
        if (Object.keys(v).sort().join(',') !== 'profile,runtime_mode,schema_version' || v.schema_version !== '1.0' || v.runtime_mode !== 'LOCAL_SANDBOX' || !v.profile || typeof v.profile !== 'object' || Array.isArray(v.profile))
            throw unavailable();
        const p = v.profile as PrivateSlackSettingsProfile;
        // The native constructor checks the complete closed profile, finite refs,
        // digest, identities and console URL. It performs no IO or provider operation.
        new NativeSlackDesiredSettings([p], proof, identity);
        if (p.tenantId !== 'tenant-local' || p.profileId !== 'local-slack-review' || p.runtimeIdentity !== 'local-slack-runtime')
            throw unavailable();
        const credentials = Object.entries(p.credentialProfiles);
        if (credentials.some(([ref, file]) => file !== '/run/slack-credentials/' + ref + '/profile.json'))
            throw unavailable();
        const profile = Object.freeze({ ...p, credentialProfiles: Object.freeze(Object.fromEntries(credentials)) });
        return Object.freeze({ profile, assertionSource: proof, identitySource: identity, gatewaySocket: '/run/gateway-workload/gateway.sock',
            nativeEnvironment: Object.freeze({ VERAXIV_GATEWAY_QUERY_BIN: '/usr/local/bin/veraxiv-gateway-query', VERAXIV_GATEWAY_PEER_UID: '21003', VERAXIV_GATEWAY_SOCKET_GID: '21011', VERAXIV_RUNTIME_CONFIGURATION_CHECK_BIN: '/usr/local/bin/veraxiv-runtime-configuration-check', VERAXIV_RUNTIME_CONFIGURATION_TRUST_CONFIG: '/run/slack-reader-config/runtime-trust.json', VERAXIV_CHANNEL_REVIEWER_CHECK_BIN: '/usr/local/bin/veraxiv-channel-reviewer-check', VERAXIV_CHANNEL_REVIEWER_TRUST_CONFIG: '/run/slack-reader-config/channel-reviewers-trust.json' }),
            database: Object.freeze({ host: '/run/veraxiv-postgres', database: 'veraxiv', user: 'vrx_slack_delivery', port: 5432, max: 2, connectionTimeoutMillis: 3000, statement_timeout: 5000, idle_in_transaction_session_timeout: 10000, application_name: 'veraxiv-slack-delivery' }) });
    }
    catch {
        throw unavailable();
    }
    finally {
        bytes?.fill(0);
    }
}

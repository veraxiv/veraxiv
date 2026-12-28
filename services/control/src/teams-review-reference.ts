import {createHash} from 'node:crypto';
import {canonicalJson} from './decision-inventory.js';
import type {TeamsInstallationPin} from './teams-review-configuration.js';

const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const invalid = () => Error('TEAMS_DESTINATION_METADATA_INVALID');

/** Canonical public destination identity only. This neither authenticates an
 * installation nor reads credentials, installs a bot or permits delivery. */
export function teamsReviewReference(pin: TeamsInstallationPin): string {
  if (!pin || typeof pin !== 'object' || Array.isArray(pin)
      || Object.keys(pin).sort().join(',') !== 'appId,botId,consoleURL,conversationId,serviceURL,teamsTenantId,tenantId'
      || Object.values(pin).some(value => typeof value !== 'string')) throw invalid();
  let consoleURL: URL;
  try { consoleURL = new URL(pin.consoleURL); } catch { throw invalid(); }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(pin.tenantId)
      || !guid.test(pin.teamsTenantId) || !guid.test(pin.appId) || pin.botId !== `28:${pin.appId}`
      || !/^[A-Za-z0-9][A-Za-z0-9._:@;=+,\-]{0,1023}$/.test(pin.conversationId)
      || pin.serviceURL !== 'https://smba.trafficmanager.net/teams/'
      || pin.consoleURL.length > 2048 || consoleURL.href !== pin.consoleURL || consoleURL.protocol !== 'https:'
      || consoleURL.username || consoleURL.password || consoleURL.search || consoleURL.hash
      || !/^https:\/\/[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:\/[-A-Za-z0-9._~:@%/]*)?$/.test(pin.consoleURL)) throw invalid();
  const metadata = {schema_version:'1.0', provider:'teams', tenant_id:pin.tenantId,
    teams_tenant_id:pin.teamsTenantId, app_id:pin.appId, bot_id:pin.botId,
    conversation_id:pin.conversationId, service_url:pin.serviceURL, console_url:pin.consoleURL};
  return 'teams-review-' + createHash('sha256').update(canonicalJson(metadata)).digest('hex');
}

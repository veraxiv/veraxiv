import { readOwnerPrivateBytes as privateBytes } from "./owner-private-configuration.js";
import { rejectDuplicateJsonKeys } from "./strict-json.js";
import { SlackReviewDelivery } from "./slack-review-delivery.js";
import {createHash} from "node:crypto";
import {canonicalJson} from "./decision-inventory.js";

const unavailable = () => new Error("SLACK_PRIVATE_CONFIGURATION_UNAVAILABLE");


export type SlackInstallationPin = Readonly<{
  tenantId: string;
  teamId: string;
  channelId: string;
  botId: string;
  consoleURL: string;
}>;

/** Public destination metadata only; credential bytes are never hashed here.
 * Must match the native-owned link's explicit canonical SQL serialization. */
export function slackReviewReference(pin:SlackInstallationPin):string{
  if(!pin||typeof pin!=="object"||Array.isArray(pin)||Object.keys(pin).sort().join(',')!=="botId,channelId,consoleURL,teamId,tenantId"
    ||Object.values(pin).some(value=>typeof value!=="string"))throw new Error("SLACK_DESTINATION_METADATA_INVALID");
  let url:URL;try{url=new URL(pin.consoleURL);}catch{throw new Error("SLACK_DESTINATION_METADATA_INVALID");}
  if(!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(pin.tenantId)||!/^T[A-Z0-9]{2,127}$/.test(pin.teamId)||!/^C[A-Z0-9]{2,127}$/.test(pin.channelId)||!/^B[A-Z0-9]{2,127}$/.test(pin.botId)
    ||pin.consoleURL.length>2048||url.href!==pin.consoleURL||url.protocol!=="https:"||url.username||url.password||url.search||url.hash
    ||!/^https:\/\/[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:\/[-A-Za-z0-9._~:@%/]*)?$/.test(pin.consoleURL))throw new Error("SLACK_DESTINATION_METADATA_INVALID");
  return 'slack-review-'+createHash('sha256').update(canonicalJson({schema_version:'1.0',provider:'slack',tenant_id:pin.tenantId,team_id:pin.teamId,channel_id:pin.channelId,bot_id:pin.botId,console_url:pin.consoleURL})).digest('hex');
}

/** Private operator provisioned profile, not an installation API. The caller
 * must obtain the expected pins from its current authorized installation and
 * verify native action/reviewer context before using the returned sender. */
export function loadSlackReviewDelivery(
  path: string,
  expected: SlackInstallationPin,
  transport: typeof fetch = fetch,
  clock?: () => number,
): SlackReviewDelivery {
  let profile: Buffer | undefined;
  let token: Buffer | undefined;
  let secret: Buffer | undefined;
  try {
    profile = privateBytes(path, 8192);
    const source = new TextDecoder("utf-8", { fatal: true }).decode(profile);
    rejectDuplicateJsonKeys(source);
    const value: unknown = JSON.parse(source);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw unavailable();
    const v = value as Record<string, unknown>;
    if (Object.keys(v).sort().join(",") !== "action_secret_file,bot_id,bot_token_file,channel_id,console_url,schema_version,team_id,tenant_id" ||
        v.schema_version !== "1.0" || v.tenant_id !== expected.tenantId || v.team_id !== expected.teamId ||
        v.channel_id !== expected.channelId || v.bot_id !== expected.botId || v.console_url !== expected.consoleURL ||
        typeof v.bot_token_file !== "string" || typeof v.action_secret_file !== "string" ||
        new Set([path, v.bot_token_file, v.action_secret_file]).size !== 3) throw unavailable();
    token = privateBytes(v.bot_token_file, 512);
    secret = privateBytes(v.action_secret_file, 128);
    return new SlackReviewDelivery({ ...expected, botToken: token, actionSecret: secret }, transport, clock);
  } catch { throw unavailable(); }
  finally { profile?.fill(0); token?.fill(0); secret?.fill(0); }
}

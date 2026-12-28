import {
  buildSlackApprovalCard,
  signReviewActionToken,
  type ReviewActionClaims,
} from "./approval-integrations.js";
import { rejectDuplicateJsonKeys } from "./strict-json.js";

type Configuration = Readonly<{
  tenantId: string;
  teamId: string;
  channelId: string;
  botId: string;
  botToken: Uint8Array;
  actionSecret: Uint8Array;
  consoleURL: string;
}>;
export type SlackDeliveryResult =
  | Readonly<{
      status: "SENT";
      channelId: string;
      messageId: string;
      approvalAuthority: "NONE";
    }>
  | Readonly<{
      status: "REJECTED" | "OUTCOME_UNKNOWN";
      approvalAuthority: "NONE";
    }>;
function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
/** Private outbound transport, not a public send endpoint. Orchestration must
 * prepare claims from the current native approval context and an authorized
 * installed workspace. No message or button grants execution permission. */
export class SlackReviewDelivery {
  #token: string;
  #secret: Buffer;
  private readonly configuration: Readonly<
    Omit<Configuration, "botToken" | "actionSecret">
  >;
  private readonly stop = new AbortController();
  constructor(
    config: Configuration,
    private readonly transport: typeof fetch = fetch,
    private readonly clock = () => Math.floor(Date.now() / 1000),
  ) {
    let origin: URL;
    try {
      origin = new URL(config.consoleURL);
    } catch {
      throw new Error("SLACK_DELIVERY_CONFIGURATION_INVALID");
    }
    if (
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(config.tenantId) ||
      !/^T[A-Z0-9]{2,127}$/.test(config.teamId) ||
      !/^C[A-Z0-9]{2,127}$/.test(config.channelId) ||
      !/^B[A-Z0-9]{2,127}$/.test(config.botId) ||
      origin.protocol !== "https:" ||
      origin.username ||
      origin.password ||
      origin.search ||
      origin.hash ||
      !(config.botToken instanceof Uint8Array) ||
      config.botToken.length > 512 ||
      !(config.actionSecret instanceof Uint8Array) ||
      config.actionSecret.length < 32 ||
      config.actionSecret.length > 128
    )
      throw new Error("SLACK_DELIVERY_CONFIGURATION_INVALID");
    this.#token = new TextDecoder("utf-8", { fatal: true }).decode(
      config.botToken,
    );
    if (!/^xoxb-[A-Za-z0-9-]{16,500}$/.test(this.#token))
      throw new Error("SLACK_DELIVERY_CONFIGURATION_INVALID");
    this.#secret = Buffer.from(config.actionSecret);
    this.configuration = Object.freeze({
      tenantId: config.tenantId,
      teamId: config.teamId,
      channelId: config.channelId,
      botId: config.botId,
      consoleURL: origin.href,
    });
  }
  private async post(
    method: "auth.test" | "chat.postMessage",
    body: unknown,
    signal: AbortSignal,
  ) {
    const response = await this.transport(`https://slack.com/api/${method}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.#token}`,
        "Content-Type": "application/json; charset=utf-8",
      },
      body: JSON.stringify(body),
      redirect: "error",
      signal,
    });
    if (response.status !== 200 || !response.body) {
      await response.body?.cancel();
      throw new Error("SLACK_DELIVERY_UNAVAILABLE");
    }
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      for (;;) {
        const result = await reader.read();
        if (result.done) break;
        size += result.value.length;
        if (size > 32768) {
          await reader.cancel();
          throw new Error("SLACK_DELIVERY_UNAVAILABLE");
        }
        chunks.push(result.value);
      }
    } finally {
      reader.releaseLock();
    }
    const source = new TextDecoder("utf-8", { fatal: true }).decode(
      Buffer.concat(chunks),
    );
    rejectDuplicateJsonKeys(source);
    const value: unknown = JSON.parse(source);
    if (!object(value)) throw new Error("SLACK_DELIVERY_UNAVAILABLE");
    return value;
  }
  async send(claims: ReviewActionClaims): Promise<SlackDeliveryResult> {
    if (this.stop.signal.aborted) throw new Error("SLACK_DELIVERY_UNAVAILABLE");
    const now = this.clock();
    if (
      !Number.isSafeInteger(now) ||
      claims.provider !== "slack" ||
      claims.tenant_id !== this.configuration.tenantId ||
      claims.installation_id !== this.configuration.teamId ||
      !Number.isSafeInteger(claims.expires_at) ||
      claims.expires_at <= now ||
      claims.expires_at > now + 300
    )
      throw new Error("SLACK_DELIVERY_CONTEXT_INVALID");
    const reviewToken = signReviewActionToken(this.#secret, claims);
    const card = buildSlackApprovalCard({
      actionId: claims.action_id,
      actionDigest: claims.action_digest,
      consoleURL: this.configuration.consoleURL,
      tenantId: this.configuration.tenantId,
      reviewToken,
    });
    const signal = AbortSignal.any([
      this.stop.signal,
      AbortSignal.timeout(8000),
    ]);
    try {
      const identity = await this.post("auth.test", {}, signal);
      if (
        identity.ok !== true ||
        identity.team_id !== this.configuration.teamId ||
        identity.bot_id !== this.configuration.botId
      )
        return Object.freeze({ status: "REJECTED", approvalAuthority: "NONE" });
    } catch {
      return Object.freeze({ status: "REJECTED", approvalAuthority: "NONE" });
    }
    if (signal.aborted || this.clock() >= claims.expires_at)
      return Object.freeze({ status: "REJECTED", approvalAuthority: "NONE" });
    try {
      const value = await this.post(
        "chat.postMessage",
        {
          channel: this.configuration.channelId,
          ...card,
          unfurl_links: false,
          unfurl_media: false,
        },
        signal,
      );
      if (value.ok === false)
        return Object.freeze({ status: "REJECTED", approvalAuthority: "NONE" });
      if (
        value.ok !== true ||
        value.channel !== this.configuration.channelId ||
        typeof value.ts !== "string" ||
        !/^\d{1,16}\.\d{1,8}$/.test(value.ts) ||
        signal.aborted
      )
        throw new Error("SLACK_DELIVERY_UNCONFIRMED");
      return Object.freeze({
        status: "SENT",
        channelId: this.configuration.channelId,
        messageId: value.ts,
        approvalAuthority: "NONE",
      });
    } catch {
      return Object.freeze({
        status: "OUTCOME_UNKNOWN",
        approvalAuthority: "NONE",
      });
    }
  }
  dispose() {
    this.stop.abort();
    this.#secret.fill(0);
    this.#token = "";
  }
}

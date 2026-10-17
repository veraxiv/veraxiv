import { rejectDuplicateJsonKeys } from "./strict-json.js";
import {channelReviewURL} from './channel-review-navigation.js';
import {loadApprovalChannelPrivateConfiguration} from './approval-channel-private-configuration.js';
import {managedChannelReviewer} from './channel-reviewer-resolution.js';
import {teamsReviewReference} from './teams-review-reference.js';
import type {TeamsInstallationPin} from './teams-review-configuration.js';
import {githubReviewReference,type GitHubReviewDestination} from './github-review-reference.js';
import {acceptManagedGitHubReview,PostgresManagedGitHubReviewBindingResolver} from './github-review-managed.js';
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { IncomingHttpHeaders } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Pool } from "pg";
import { decodeProtectedHeader, jwtVerify } from "jose";
import type { TrustedControlContext } from "./policy-lifecycle.js";

export type ReviewProvider = "github" | "slack" | "teams";
export type ReviewDisposition = "APPROVED" | "DENIED";
export type ReviewContextClaims<V extends '1.0'|'1.1'|'1.2'|'1.3'='1.0'> = Readonly<{
  schema_version: V;
  installation_id: string;
  tenant_id: string;
  action_id: string;
  action_digest: string;
  decision_context_digest: string;
  expires_at: number;
  nonce: string;
}>;
export type ManagedTeamsActionClaims = Readonly<ReviewContextClaims<'1.3'> & {
  provider:'teams'; disposition:ReviewDisposition; reviewer_principal_id:string; binding_generation:number;
  teams_tenant_id:string; teams_app_id:string; conversation_id:string; service_url:string;
}>;
export type ReviewActionClaims = ManagedTeamsActionClaims | Readonly<(ReviewContextClaims | (ReviewContextClaims<'1.1'>&{reviewer_principal_id:string}) | (ReviewContextClaims<'1.2'>&{reviewer_principal_id:string;binding_generation:number})) & {
  provider: "slack" | "teams";
  disposition: ReviewDisposition;
}>;
export type GitHubReviewBinding = Readonly<ReviewContextClaims & { expected_head_sha: string }>;

export type ExternalReviewer = Readonly<{
  tenantId: string;
  principalId: string;
  roles: readonly string[];
  active: boolean;
  bindingGeneration?:number;
  externalUserId?:string;
}>;

export type ReviewHandoff = Readonly<{
  provider: ReviewProvider;
  installationId: string;
  providerEventId: string;
  tenantId: string;
  reviewerPrincipalId: string;
  actionId: string;
  actionDigest: string;
  decisionContextDigest: string;
  disposition: ReviewDisposition;
  expiresAt: string;
  requiresBrowserStepUp: true;
  approvalAuthority: "NONE";
}>;

export interface ExternalReviewerResolver {
  resolve(provider: ReviewProvider, installationId: string, externalUserId: string, tenantId: string): Promise<ExternalReviewer | undefined>;
}

export interface GitHubReviewBindingResolver {
  resolve(installationId: string, repository: string, pullNumber: number): Promise<GitHubReviewBinding | undefined>;
}

export interface ReviewHandoffStore {
  /** Atomic insert into an immutable event table; false means delivery or nonce replay. */
  record(handoff: ReviewHandoff, nonce: string,source?:Readonly<{externalUserId:string;bindingGeneration?:number}>): Promise<boolean>;
  readForReviewer(tenantId: string, reviewerPrincipalId: string, providerEventId: string): Promise<ReviewHandoff | undefined>;
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const EXTERNAL_ID = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const NONCE = /^[A-Za-z0-9_-]{32,128}$/;
const MAX_SLACK_BODY = 128 * 1024;
const MAX_GITHUB_BODY = 2 * 1024 * 1024;
const MAX_TEAMS_BODY = 256 * 1024;
const BOT_ISSUER = "https://api.botframework.com";
const BOT_JWKS = "https://login.botframework.com/v1/.well-known/keys";
const TEAMS_CHANNEL = "msteams";

function hmac(secret: Uint8Array, message: Uint8Array | string) {
  return createHmac("sha256", secret).update(message).digest();
}

function safeEqual(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && timingSafeEqual(a, b);
}

function boundedText(value: unknown, max = 256): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max && !/[\u0000-\u001f\u007f]/.test(value);
}

export function validActionClaims(value: unknown, provider?: "slack" | "teams"): value is ReviewActionClaims {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  const keys = Object.keys(v).sort().join(",");
  const teams=v.schema_version==='1.3',managed=v.schema_version==='1.2'||teams,assigned=v.schema_version==='1.1'||managed;
  const expected=teams?'action_digest,action_id,binding_generation,conversation_id,decision_context_digest,disposition,expires_at,installation_id,nonce,provider,reviewer_principal_id,schema_version,service_url,teams_app_id,teams_tenant_id,tenant_id':managed?"action_digest,action_id,binding_generation,decision_context_digest,disposition,expires_at,installation_id,nonce,provider,reviewer_principal_id,schema_version,tenant_id":assigned?"action_digest,action_id,decision_context_digest,disposition,expires_at,installation_id,nonce,provider,reviewer_principal_id,schema_version,tenant_id":"action_digest,action_id,decision_context_digest,disposition,expires_at,installation_id,nonce,provider,schema_version,tenant_id";
  const guid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  return keys === expected
    && (!teams||v.provider==='teams'&&typeof v.installation_id==='string'&&/^teams-review-[0-9a-f]{64}$/.test(v.installation_id)
      && typeof v.teams_tenant_id==='string'&&guid.test(v.teams_tenant_id)&&typeof v.teams_app_id==='string'&&guid.test(v.teams_app_id)
      && typeof v.conversation_id==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:@;=+,\-]{0,1023}$/.test(v.conversation_id)
      && v.service_url==='https://smba.trafficmanager.net/teams/')
    && (!managed||Number.isSafeInteger(v.binding_generation)&&Number(v.binding_generation)>=1)
    && (assigned?typeof v.reviewer_principal_id==='string'&&ID.test(v.reviewer_principal_id):v.schema_version==='1.0') && (v.provider === "slack" || v.provider === "teams")
    && (!provider || v.provider === provider) && boundedText(v.installation_id, 256) && typeof v.tenant_id === "string" && ID.test(v.tenant_id)
    && typeof v.action_id === "string" && ID.test(v.action_id) && typeof v.action_digest === "string" && DIGEST.test(v.action_digest) && typeof v.decision_context_digest === "string" && DIGEST.test(v.decision_context_digest)
    && (v.disposition === "APPROVED" || v.disposition === "DENIED")
    && Number.isSafeInteger(v.expires_at) && typeof v.nonce === "string" && NONCE.test(v.nonce);
}

/** Server-only HMAC value put into a provider action's opaque data field. */
export function signReviewActionToken(secret: Uint8Array, claims: ReviewActionClaims): string {
  if (secret.byteLength < 32 || !validActionClaims(claims)) throw new Error("REVIEW_TOKEN_CONFIGURATION_INVALID");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = hmac(secret, `veraxiv:approval-handoff:v1.${payload}`).toString("base64url");
  return `v1.${payload}.${signature}`;
}

function verifyReviewActionToken(secret: Uint8Array, token: unknown, provider: "slack" | "teams", now: number): ReviewActionClaims {
  if (secret.byteLength < 32 || typeof token !== "string" || token.length > 4096) throw new Error("REVIEW_TOKEN_INVALID");
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1" || !/^[A-Za-z0-9_-]+$/.test(parts[1]!) || !/^[A-Za-z0-9_-]{43}$/.test(parts[2]!)) throw new Error("REVIEW_TOKEN_INVALID");
  const expected = hmac(secret, `veraxiv:approval-handoff:v1.${parts[1]}`);
  let provided: Buffer;
  try { provided = Buffer.from(parts[2]!, "base64url"); } catch { throw new Error("REVIEW_TOKEN_INVALID"); }
  if (!safeEqual(expected, provided)) throw new Error("REVIEW_TOKEN_INVALID");
  let claims: unknown;
  try { claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")); } catch { throw new Error("REVIEW_TOKEN_INVALID"); }
  if (!validActionClaims(claims, provider) || claims.expires_at <= now || claims.expires_at > now + 24 * 60 * 60) throw new Error("REVIEW_TOKEN_EXPIRED_OR_INVALID");
  return claims;
}

function verifySlackSignature(raw: Uint8Array, headers: IncomingHttpHeaders, signingSecret: Uint8Array, now: number) {
  if (raw.byteLength < 1 || raw.byteLength > MAX_SLACK_BODY || signingSecret.byteLength < 32) throw new Error("SLACK_REQUEST_INVALID");
  const timestamp = headers["x-slack-request-timestamp"];
  const signature = headers["x-slack-signature"];
  if (typeof timestamp !== "string" || !/^\d{10}$/.test(timestamp) || typeof signature !== "string" || !/^v0=[0-9a-f]{64}$/.test(signature)) throw new Error("SLACK_SIGNATURE_INVALID");
  const seconds = Number(timestamp);
  if (Math.abs(Math.floor(now / 1000) - seconds) > 300) throw new Error("SLACK_REPLAY_WINDOW_EXCEEDED");
  const expected = hmac(signingSecret, Buffer.concat([Buffer.from(`v0:${timestamp}:`), Buffer.from(raw)])).toString("hex");
  if (!safeEqual(Buffer.from(`v0=${expected}`), Buffer.from(signature))) throw new Error("SLACK_SIGNATURE_INVALID");
}

function parseRawObject(raw: Uint8Array, max: number): Record<string, unknown> {
  if (raw.byteLength < 1 || raw.byteLength > max) throw new Error("PROVIDER_BODY_INVALID");
  let value: unknown;
  try { const text = new TextDecoder("utf-8", {fatal: true}).decode(raw); rejectDuplicateJsonKeys(text); value = JSON.parse(text); } catch { throw new Error("PROVIDER_BODY_INVALID"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("PROVIDER_BODY_INVALID");
  return value as Record<string, unknown>;
}

function slackPayload(raw: Uint8Array): Record<string, unknown> {
  if (raw.byteLength < 1 || raw.byteLength > MAX_SLACK_BODY) throw new Error("SLACK_REQUEST_INVALID");
  try {
    const text = new TextDecoder("utf-8", {fatal: true}).decode(raw);
    const fields = text.split("&");
    if (fields.length !== 1) throw new Error("SLACK_PAYLOAD_INVALID");
    const separator = text.indexOf("=");
    if (separator < 0 || decodeURIComponent(text.slice(0, separator).replace(/\+/g, " ")) !== "payload") throw new Error("SLACK_PAYLOAD_INVALID");
    const json = decodeURIComponent(text.slice(separator + 1).replace(/\+/g, " "));
    return parseRawObject(Buffer.from(json), MAX_SLACK_BODY);
  } catch { throw new Error("SLACK_PAYLOAD_INVALID"); }

}

function externalReviewer(value: ExternalReviewer | undefined, tenantId: string, requiredRoles: readonly string[]) {
  if (!value || value.bindingGeneration!==undefined || !value.active || value.tenantId !== tenantId || !ID.test(value.principalId)
    || requiredRoles.length === 0 || requiredRoles.some((role) => !value.roles.includes(role))) throw new Error("REVIEWER_NOT_AUTHORIZED");
  return value;
}

function selectedChannelReviewer(value:ExternalReviewer|undefined,claims:ReviewActionClaims){
  if(claims.schema_version==='1.0')return externalReviewer(value,claims.tenant_id,['release-manager']);
  const managed=claims.schema_version==='1.2'||claims.schema_version==='1.3';
  if(managed?(value?.bindingGeneration!==claims.binding_generation):value?.bindingGeneration!==undefined)throw new Error('REVIEWER_NOT_AUTHORIZED');
  if(!value||value.active!==true||value.tenantId!==claims.tenant_id||value.principalId!==claims.reviewer_principal_id
    ||!Array.isArray(value.roles)||value.roles.length>128||value.roles.some(role=>typeof role!=='string'||!ID.test(role)))throw new Error('REVIEWER_NOT_AUTHORIZED');
  // Only a routing pointer. Native current policy and MFA still decide whether
  // this exact registered human can record an authoritative approval.
  return value;
}

async function persistHandoff(
  provider: ReviewProvider, installationId: string, providerEventId: string,
  context: ReviewContextClaims<'1.0'|'1.1'|'1.2'|'1.3'>&{binding_generation?:number}, disposition: ReviewDisposition, reviewer: ExternalReviewer, store: ReviewHandoffStore,externalUserId:string,
) {
  const handoff: ReviewHandoff = Object.freeze({
    provider, installationId, providerEventId, tenantId: reviewer.tenantId,
    reviewerPrincipalId: reviewer.principalId, actionId: context.action_id,
    actionDigest: context.action_digest, decisionContextDigest: context.decision_context_digest,
    disposition, expiresAt: new Date(context.expires_at * 1000).toISOString(),
    requiresBrowserStepUp: true, approvalAuthority: "NONE",
  });
  if (!await store.record(handoff, context.nonce,{externalUserId,...(context.schema_version==='1.2'||context.schema_version==='1.3'?{bindingGeneration:context.binding_generation}:{})})) throw new Error("REVIEW_EVENT_REPLAYED");
  return handoff;
}

export type SlackReviewConfig = Readonly<{ signingSecret: Uint8Array; actionSecret: Uint8Array; now?: () => number }>;

export async function acceptSlackReview(
  raw: Uint8Array, headers: IncomingHttpHeaders, config: SlackReviewConfig,
  reviewers: ExternalReviewerResolver, store: ReviewHandoffStore,
): Promise<ReviewHandoff> {
  const now = config.now?.() ?? Date.now();
  verifySlackSignature(raw, headers, config.signingSecret, now);
  const payload = slackPayload(raw);
  const team = payload.team as Record<string, unknown> | undefined;
  const user = payload.user as Record<string, unknown> | undefined;
  const actions = payload.actions;
  if (payload.type !== "block_actions" || !boundedText(team?.id) || !boundedText(user?.id) || !Array.isArray(actions) || actions.length !== 1) throw new Error("SLACK_PAYLOAD_INVALID");
  const action = actions[0] as Record<string, unknown>;
  if (action.action_id !== "veraxiv_review" || !boundedText(action.action_ts) || !boundedText(action.value, 4096)) throw new Error("SLACK_ACTION_INVALID");
  const claims = verifyReviewActionToken(config.actionSecret, action.value, "slack", now / 1000);
  if (claims.installation_id !== team.id) throw new Error("REVIEW_TARGET_MISMATCH");
  const identity = selectedChannelReviewer(await reviewers.resolve("slack", team.id, user.id, claims.tenant_id), claims);
  return persistHandoff("slack", team.id, slackProviderEventId(action.action_ts), claims, claims.disposition, identity, store,user.id);
}

export function buildSlackApprovalCard(input: Readonly<{
  actionId: string; actionDigest: string; consoleURL: string; reviewToken: string; tenantId?:string;
}>) {
  if (!ID.test(input.actionId) || !DIGEST.test(input.actionDigest)
    || !safeConsoleURL(input.consoleURL) || !boundedText(input.reviewToken, 4096)) throw new Error("APPROVAL_NOTIFICATION_INVALID");
  return Object.freeze({
    text: `Veraxiv review required for ${input.actionId}`,
    blocks: [
      { type: "section", text: { type: "mrkdwn", text: `*Action:* ${input.actionId}\n*Action digest:* \`${input.actionDigest}\`` } },
      { type: "actions", elements: [
        { type: "button", action_id: "veraxiv_review", text: { type: "plain_text", text: "Start review handoff" }, value: input.reviewToken },
        { type: "button", text: { type: "plain_text", text: "Open Veraxiv" }, url: channelReviewURL(input.consoleURL,input.actionId,input.tenantId) },
      ] },
    ],
  });
}

export function buildTeamsApprovalCard(input: Readonly<{
  actionId: string; actionDigest: string; consoleURL: string; reviewToken: string; tenantId?:string;
}>) {
  if (!ID.test(input.actionId) || !DIGEST.test(input.actionDigest)
    || !safeConsoleURL(input.consoleURL) || !boundedText(input.reviewToken, 4096)) throw new Error("APPROVAL_NOTIFICATION_INVALID");
  return Object.freeze({
    type: "AdaptiveCard", version: "1.5",
    body: [
      { type: "TextBlock", text: "Veraxiv approval review", weight: "Bolder", wrap: true },
      { type: "FactSet", facts: [
        { title: "Action", value: input.actionId }, { title: "Action digest", value: input.actionDigest },
      ] },
      { type: "TextBlock", text: "Review in Veraxiv. This card does not grant execution authority.", wrap: true },
    ],
    actions: [
      { type: "Action.Execute", title: "Start review handoff", verb: "veraxivReview", data: { veraxiv_review_token: input.reviewToken }, fallback: { type: "Action.Submit", data: { veraxiv_review_token: input.reviewToken } } },
      { type: "Action.OpenUrl", title: "Open Veraxiv", url: channelReviewURL(input.consoleURL,input.actionId,input.tenantId) },
    ],
  });
}

function safeConsoleURL(value: string) {
  try { const url = new URL(value); return url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash; }
  catch { return false; }
}


function verifyGitHubSignature(raw: Uint8Array, headers: IncomingHttpHeaders, secret: Uint8Array) {
  if (raw.byteLength < 1 || raw.byteLength > MAX_GITHUB_BODY || secret.byteLength < 32) throw new Error("GITHUB_REQUEST_INVALID");
  const signature = headers["x-hub-signature-256"];
  if (typeof signature !== "string" || !/^sha256=[0-9a-f]{64}$/.test(signature)) throw new Error("GITHUB_SIGNATURE_INVALID");
  const expected = Buffer.from(`sha256=${hmac(secret, raw).toString("hex")}`);
  if (!safeEqual(expected, Buffer.from(signature))) throw new Error("GITHUB_SIGNATURE_INVALID");
}

export async function acceptGitHubReview(
  raw: Uint8Array, headers: IncomingHttpHeaders, webhookSecret: Uint8Array,
  bindings: GitHubReviewBindingResolver, reviewers: ExternalReviewerResolver, store: ReviewHandoffStore,
  now = Date.now(),
): Promise<ReviewHandoff> {
  verifyGitHubSignature(raw, headers, webhookSecret);
  const event = headers["x-github-event"];
  const delivery = headers["x-github-delivery"];
  if (event !== "pull_request_review" || typeof delivery !== "string" || !/^[0-9a-f-]{36}$/.test(delivery)) throw new Error("GITHUB_EVENT_INVALID");
  const payload = parseRawObject(raw, MAX_GITHUB_BODY);
  const installation = payload.installation as Record<string, unknown> | undefined;
  const repository = payload.repository as Record<string, unknown> | undefined;
  const sender = payload.sender as Record<string, unknown> | undefined;
  const pr = payload.pull_request as Record<string, unknown> | undefined;
  const review = payload.review as Record<string, unknown> | undefined;
  if (payload.action !== "submitted" || !Number.isSafeInteger(installation?.id) || !boundedText(repository?.full_name, 256)
    || !Number.isSafeInteger(pr?.number) || !Number.isSafeInteger(sender?.id) || !boundedText(review?.state, 64)
    || !boundedText(review?.commit_id, 64)) throw new Error("GITHUB_EVENT_INVALID");
  const installationId = String(installation!.id);
  const claims = await bindings.resolve(installationId, String(repository!.full_name), Number(pr!.number));
  if (!claims || claims.schema_version !== "1.0" || !ID.test(claims.tenant_id) || !ID.test(claims.action_id)
    || claims.expires_at * 1000 <= now || claims.expires_at * 1000 > now + 24 * 60 * 60 * 1000
    || !DIGEST.test(claims.action_digest) || !DIGEST.test(claims.decision_context_digest)
    || !/^[0-9a-f]{40,64}$/.test(claims.expected_head_sha) || !NONCE.test(claims.nonce)) throw new Error("GITHUB_REVIEW_BINDING_INVALID");
  if (review!.commit_id !== claims.expected_head_sha) throw new Error("GITHUB_HEAD_MISMATCH");
  const disposition: ReviewDisposition = review!.state === "approved" ? "APPROVED" : review!.state === "changes_requested" ? "DENIED" : (() => { throw new Error("GITHUB_REVIEW_STATE_INVALID"); })();
  const reviewer = externalReviewer(await reviewers.resolve("github", installationId, String(sender!.id), claims.tenant_id), claims.tenant_id, ["release-manager"]);
  return persistHandoff("github", installationId, delivery, claims, disposition, reviewer, store,String(sender!.id));
}

export class PostgresGitHubReviewBindingResolver implements GitHubReviewBindingResolver {
  constructor(private readonly pool: Pool) {}

  async resolve(installationId: string, repository: string, pullNumber: number): Promise<GitHubReviewBinding | undefined> {
    const result = await this.pool.query<{
      tenant_id: string; action_id: string; action_digest: string; decision_context_digest: string;
      expected_head_sha: string; expires_at: Date; nonce: string;
    }>(
      "SELECT tenant_id,action_id,action_digest,decision_context_digest,expected_head_sha,expires_at,nonce FROM vrx_control.resolve_github_review_binding($1,$2,$3)",
      [installationId, repository, pullNumber],
    );
    const row = result.rows[0];
    return row ? {
      schema_version: "1.0", installation_id: installationId, tenant_id: row.tenant_id, action_id: row.action_id,
      action_digest: row.action_digest, decision_context_digest: row.decision_context_digest,
      expected_head_sha: row.expected_head_sha, expires_at: Math.floor(row.expires_at.getTime() / 1000), nonce: row.nonce,
    } : undefined;
  }
}

export interface TeamsEndorsedKeyResolver {
  resolve(kid: string, channelId: string): Promise<KeyObject>;
}

/** Fetches only Microsoft's fixed Bot Connector JWKS and requires the channel endorsement. */
export class RemoteTeamsEndorsedKeyResolver implements TeamsEndorsedKeyResolver {
  private keys: readonly Record<string, unknown>[] = [];
  private loadedAt = 0;
  constructor(private readonly fetcher: typeof fetch = fetch, private readonly now: () => number = Date.now) {}

  async resolve(kid: string, channelId: string): Promise<KeyObject> {
    if (channelId !== TEAMS_CHANNEL || !boundedText(kid, 256)) throw new Error("TEAMS_CHANNEL_UNTRUSTED");
    if (this.now() - this.loadedAt > 23 * 60 * 60 * 1000 || this.keys.length === 0) await this.refresh();
    const entry = this.keys.find((key) => key.kid === kid && Array.isArray(key.endorsements) && key.endorsements.includes(channelId));
    if (!entry || entry.kty !== "RSA" || typeof entry.n !== "string" || typeof entry.e !== "string") throw new Error("TEAMS_CHANNEL_UNTRUSTED");
    try { return createPublicKey({ key: { kty: "RSA", n: entry.n, e: entry.e, ...(typeof entry.alg === "string" ? { alg: entry.alg } : {}) }, format: "jwk" }); }
    catch { throw new Error("TEAMS_KEY_UNAVAILABLE"); }
  }

  private async refresh() {
    let response: Response;
    try { response = await this.fetcher(BOT_JWKS, { method: "GET", redirect: "error", signal: AbortSignal.timeout(3000), headers: { accept: "application/json" } }); }
    catch { throw new Error("TEAMS_KEY_UNAVAILABLE"); }
    if (!response.ok) throw new Error("TEAMS_KEY_UNAVAILABLE");
    const text = await response.text();
    if (Buffer.byteLength(text) > 1_048_576) throw new Error("TEAMS_KEY_UNAVAILABLE");
    let value: unknown;
    try { value = JSON.parse(text); } catch { throw new Error("TEAMS_KEY_UNAVAILABLE"); }
    const keys = value && typeof value === "object" && Array.isArray((value as Record<string, unknown>).keys) ? (value as { keys: unknown[] }).keys : undefined;
    if (!keys || keys.length === 0 || keys.length > 128 || keys.some((entry) => !entry || typeof entry !== "object" || Array.isArray(entry))) throw new Error("TEAMS_KEY_UNAVAILABLE");
    this.keys = keys as Record<string, unknown>[];
    this.loadedAt = this.now();
  }
}

export type TeamsActivityAuthenticator = Readonly<{ appId: string; keys: TeamsEndorsedKeyResolver; now?: () => number; managedDestination?:TeamsInstallationPin }>;

async function verifyTeamsAuthorization(authorization: string | undefined, activity: Record<string, unknown>, config: TeamsActivityAuthenticator) {
  if (typeof authorization !== "string" || !/^Bearer [A-Za-z0-9._-]+$/.test(authorization) || !boundedText(config.appId, 256)) throw new Error("TEAMS_AUTHENTICATION_FAILED");
  const token = authorization.slice(7);
  try {
    const header = decodeProtectedHeader(token);
    if (header.alg !== "RS256" || typeof header.kid !== "string") throw new Error("TEAMS_AUTHENTICATION_FAILED");
    const key = await config.keys.resolve(header.kid, TEAMS_CHANNEL);
    const { payload } = await jwtVerify(token, key, {
      issuer: BOT_ISSUER, audience: config.appId, algorithms: ["RS256"],
      requiredClaims: ["iss", "aud", "exp"], clockTolerance: 300,
      currentDate: new Date(config.now?.() ?? Date.now()),
    });
    const serviceURL = activity.serviceUrl;
    const tokenServiceURL = payload.serviceUrl;
    if (typeof serviceURL !== "string" || typeof tokenServiceURL !== "string" || serviceURL !== tokenServiceURL) throw new Error("TEAMS_AUTHENTICATION_FAILED");
    const parsed = new URL(serviceURL);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.hash) throw new Error("TEAMS_AUTHENTICATION_FAILED");
    return payload;
  } catch { throw new Error("TEAMS_AUTHENTICATION_FAILED"); }
}

export async function acceptTeamsReview(
  raw: Uint8Array, authorization: string | undefined, config: TeamsActivityAuthenticator,
  actionSecret: Uint8Array, reviewers: ExternalReviewerResolver, store: ReviewHandoffStore,
): Promise<ReviewHandoff> {
  const authentication=Object.freeze({...config,...(config.managedDestination?{managedDestination:Object.freeze({...config.managedDestination})}:{})});
  const activity = parseRawObject(raw, MAX_TEAMS_BODY);
  await verifyTeamsAuthorization(authorization, activity, authentication);
  if (activity.type !== "invoke" || activity.name !== "adaptiveCard/action" || activity.channelId !== TEAMS_CHANNEL || !boundedText(activity.id, 256)) throw new Error("TEAMS_ACTIVITY_INVALID");
  const from = activity.from as Record<string, unknown> | undefined;
  const channelData = activity.channelData as Record<string, unknown> | undefined;
  const tenant = channelData?.tenant as Record<string, unknown> | undefined;
  const value = activity.value as Record<string, unknown> | undefined;
  const action = value?.action as Record<string, unknown> | undefined;
  const data = action?.data as Record<string, unknown> | undefined;
  const submitData = value?.data as Record<string, unknown> | undefined;
  const supportedAction = action?.type === "Action.Execute" && action.verb === "veraxivReview"
    || action?.type === "Action.Submit" || (action === undefined && activity.name === "adaptiveCard/action");
  if (!boundedText(from?.id, 256) || !boundedText(tenant?.id, 256) || !supportedAction) throw new Error("TEAMS_ACTIVITY_INVALID");
  const claims = verifyReviewActionToken(actionSecret, data?.veraxiv_review_token ?? submitData?.veraxiv_review_token, "teams", (authentication.now?.() ?? Date.now()) / 1000);
  if(claims.schema_version==='1.3'){
    const destination=authentication.managedDestination,conversation=activity.conversation as Record<string,unknown>|undefined,recipient=activity.recipient as Record<string,unknown>|undefined;
    if(!destination||teamsReviewReference(destination)!==claims.installation_id||destination.tenantId!==claims.tenant_id
      ||destination.appId!==authentication.appId||destination.appId!==claims.teams_app_id||destination.teamsTenantId!==tenant.id||destination.teamsTenantId!==claims.teams_tenant_id
      ||destination.conversationId!==conversation?.id||destination.conversationId!==claims.conversation_id||destination.botId!==recipient?.id
      ||destination.serviceURL!==activity.serviceUrl||destination.serviceURL!==claims.service_url)throw new Error('REVIEW_TARGET_MISMATCH');
  }else if (claims.installation_id !== tenant.id) throw new Error("REVIEW_TARGET_MISMATCH");
  const reviewer = selectedChannelReviewer(await reviewers.resolve("teams", claims.installation_id, from.id, claims.tenant_id), claims);
  return persistHandoff("teams", claims.installation_id, activity.id as string, claims, claims.disposition, reviewer, store,from.id);
}

export function providerEventDigest(raw: Uint8Array) {
  return `sha256:${createHash("sha256").update(raw).digest("hex")}`;
}

type HandoffRow = {
  accepted: boolean;
};

/** Runtime PostgreSQL store persists only non-authoritative handoff events, never approval records. */
export class PostgresReviewHandoffStore implements ReviewHandoffStore, ExternalReviewerResolver {
  constructor(private readonly pool: Pool) {}

  async record(handoff: ReviewHandoff, nonce: string,source?:Readonly<{externalUserId:string;bindingGeneration?:number}>): Promise<boolean> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [handoff.tenantId]);
      const result = await client.query<HandoffRow>(
        `INSERT INTO vrx_control.approval_channel_handoffs
           (tenant_id,provider,installation_id,provider_event_id,nonce,reviewer_principal_id,action_id,action_digest,decision_context_digest,disposition,expires_at,external_user_id,binding_generation)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
         ON CONFLICT DO NOTHING RETURNING true AS accepted`,
        [handoff.tenantId, handoff.provider, handoff.installationId, handoff.providerEventId, nonce,
          handoff.reviewerPrincipalId, handoff.actionId, handoff.actionDigest, handoff.decisionContextDigest,
          handoff.disposition, handoff.expiresAt,source?.externalUserId??null,source?.bindingGeneration??null],
      );
      await client.query("COMMIT");
      return result.rowCount === 1 && result.rows[0]?.accepted === true;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally { client.release(); }
  }

  async readForReviewer(tenantId: string, reviewerPrincipalId: string, providerEventId: string): Promise<ReviewHandoff | undefined> {
    const result = await this.pool.query<{
      provider: ReviewProvider; installation_id: string; provider_event_id: string; tenant_id: string;
      reviewer_principal_id: string; action_id: string; action_digest: string; decision_context_digest: string;
      disposition: ReviewDisposition; expires_at: Date;
    }>("SELECT * FROM vrx_control.read_approval_channel_handoff($1,$2,$3)", [tenantId, reviewerPrincipalId, providerEventId]);
    const row = result.rows[0];
    if (!row) return undefined;
    return Object.freeze({
      provider: row.provider, installationId: row.installation_id, providerEventId: row.provider_event_id,
      tenantId: row.tenant_id, reviewerPrincipalId: row.reviewer_principal_id, actionId: row.action_id,
      actionDigest: row.action_digest, decisionContextDigest: row.decision_context_digest,
      disposition: row.disposition, expiresAt: row.expires_at.toISOString(),
      requiresBrowserStepUp: true, approvalAuthority: "NONE",
    });
  }

  async resolveManaged(provider:ReviewProvider,installationId:string,externalUserId:string,tenantId:string):Promise<ExternalReviewer>{
    const managed=await this.pool.query<{candidate:unknown}>('SELECT vrx_control.resolve_managed_channel_reviewer($1,$2,$3,$4) AS candidate',[provider,installationId,externalUserId,tenantId]);
    if(managed.rows.length!==1||managed.rows[0]!.candidate===null)throw new Error('CHANNEL_REVIEWER_UNVERIFIED');
    return managedChannelReviewer(tenantId,provider,installationId,externalUserId,managed.rows[0]!.candidate);
  }

  async resolve(provider: ReviewProvider, installationId: string, externalUserId: string, tenantId: string): Promise<ExternalReviewer | undefined> {
    const managed=await this.pool.query<{candidate:unknown}>('SELECT vrx_control.resolve_managed_channel_reviewer($1,$2,$3,$4) AS candidate',[provider,installationId,externalUserId,tenantId]);
    if(managed.rows.length!==1)throw new Error('CHANNEL_REVIEWER_UNVERIFIED');
    if(managed.rows[0]!.candidate!==null)return managedChannelReviewer(tenantId,provider,installationId,externalUserId,managed.rows[0]!.candidate);
    const result = await this.pool.query<{ tenant_id: string; principal_id: string; roles: string[]; active: boolean }>(
      "SELECT tenant_id,principal_id,roles,active FROM vrx_control.resolve_approval_channel_reviewer($1,$2,$3,$4)",
      [provider, installationId, externalUserId, tenantId],
    );
    const row = result.rows[0];
    return row ? { tenantId: row.tenant_id, principalId: row.principal_id, roles: row.roles, active: row.active } : undefined;
  }
}

/** Derive external callback idempotency from signed raw bytes when the provider lacks a delivery UUID. */
export function slackProviderEventId(actionTimestamp: string) {
  if (!boundedText(actionTimestamp, 64)) throw new Error("SLACK_ACTION_INVALID");
  return createHash("sha256").update(`slack-action:${actionTimestamp}`).digest("hex");
}

export type AuthenticatedControlReviewer = TrustedControlContext;

export type ApprovalIntegrationConfig = Readonly<{
  slack?: Readonly<{ signingSecret: Uint8Array; actionSecret: Uint8Array }>;
  githubWebhookSecret?: Uint8Array;
  githubManagedDestination?:GitHubReviewDestination;
  teams?: Readonly<{ appId: string; actionSecret: Uint8Array; managedDestination?:TeamsInstallationPin }>;
  consoleURL?: string;
}>;

function integrationConfigSecret(value: string | undefined, name: string) {
  if (value === undefined || value.length < 32 || value.length > 4096) throw new Error(`${name}_INVALID`);
  return Buffer.from(value, "utf8");
}

export function approvalIntegrationConfigFromEnvironment(env: NodeJS.ProcessEnv = process.env): ApprovalIntegrationConfig | undefined {
  if(env.VERAXIV_APPROVAL_CHANNEL_CONFIG!==undefined){
    if(['VERAXIV_APPROVAL_CHANNEL_TOKEN_KEY','VERAXIV_SLACK_SIGNING_SECRET','VERAXIV_GITHUB_WEBHOOK_SECRET','VERAXIV_TEAMS_BOT_APP_ID','VERAXIV_APPROVAL_CONSOLE_URL'].some(k=>env[k]!==undefined))throw new Error('APPROVAL_CHANNEL_CONFIGURATION_AMBIGUOUS');
    return loadApprovalChannelPrivateConfiguration(env.VERAXIV_APPROVAL_CHANNEL_CONFIG);
  }
  const sharedActionKey = env.VERAXIV_APPROVAL_CHANNEL_TOKEN_KEY;
  const slackSigning = env.VERAXIV_SLACK_SIGNING_SECRET;
  const githubSecret = env.VERAXIV_GITHUB_WEBHOOK_SECRET;
  const teamsAppId = env.VERAXIV_TEAMS_BOT_APP_ID;
  const consoleURL = env.VERAXIV_APPROVAL_CONSOLE_URL;
  const hasAny = sharedActionKey !== undefined || slackSigning !== undefined || githubSecret !== undefined || teamsAppId !== undefined;
  if (!hasAny) return undefined;
  const needsActionKey = slackSigning !== undefined || teamsAppId !== undefined;
  if (needsActionKey && (!sharedActionKey || sharedActionKey.length > 256)) throw new Error("APPROVAL_CHANNEL_TOKEN_KEY_REQUIRED");
  const actionKey = sharedActionKey ? Buffer.from(sharedActionKey, "base64url") : undefined;
  if (actionKey && (actionKey.byteLength < 32 || actionKey.toString("base64url") !== sharedActionKey)) throw new Error("APPROVAL_CHANNEL_TOKEN_KEY_INVALID");
  if (slackSigning === undefined && githubSecret === undefined && teamsAppId === undefined) throw new Error("APPROVAL_CHANNEL_PROVIDER_REQUIRED");
  if (consoleURL !== undefined && !safeConsoleURL(consoleURL)) throw new Error("APPROVAL_CONSOLE_URL_INVALID");
  const slack = slackSigning === undefined ? undefined : {
    signingSecret: integrationConfigSecret(slackSigning, "SLACK_SIGNING_SECRET"), actionSecret: actionKey!,
  };
  const githubWebhookSecret = githubSecret === undefined ? undefined : integrationConfigSecret(githubSecret, "GITHUB_WEBHOOK_SECRET");
  if (teamsAppId !== undefined && !boundedText(teamsAppId, 256)) throw new Error("TEAMS_BOT_APP_ID_INVALID");
  const teams = teamsAppId === undefined ? undefined : { appId: teamsAppId, actionSecret: actionKey! };
  return Object.freeze({ ...(slack ? { slack } : {}), ...(githubWebhookSecret ? { githubWebhookSecret } : {}), ...(teams ? { teams } : {}), ...(consoleURL ? { consoleURL } : {}) });
}

/** Authenticated provider callbacks only record non-authoritative review handoffs. */
export class ApprovalChannelWebhookService {
  readonly #store: PostgresReviewHandoffStore;
  readonly #githubBindings: PostgresGitHubReviewBindingResolver;
  readonly #githubManagedBindings:PostgresManagedGitHubReviewBindingResolver|undefined;
  readonly #teamsKeys: RemoteTeamsEndorsedKeyResolver;
  readonly #config: ApprovalIntegrationConfig;

  constructor(config: ApprovalIntegrationConfig, pool: Pool) {
    if (config.consoleURL !== undefined && !safeConsoleURL(config.consoleURL)) throw new Error("APPROVAL_CONSOLE_URL_INVALID");
    const destination=config.teams?.managedDestination?Object.freeze({...config.teams.managedDestination}):undefined;
    if(destination){
      teamsReviewReference(destination);
      if(destination.appId!==config.teams!.appId||destination.consoleURL!==config.consoleURL)throw Error('TEAMS_DESTINATION_METADATA_INVALID');
    }
    const github=config.githubManagedDestination?Object.freeze({...config.githubManagedDestination}):undefined;
    if(github){githubReviewReference(github);if(!config.githubWebhookSecret||github.consoleURL!==config.consoleURL)throw Error('GITHUB_REVIEW_DESTINATION_INVALID');}
    this.#config=Object.freeze({...(config.consoleURL!==undefined?{consoleURL:config.consoleURL}:{}),
      ...(config.slack?{slack:Object.freeze({signingSecret:Buffer.from(config.slack.signingSecret),actionSecret:Buffer.from(config.slack.actionSecret)})}:{}),
      ...(config.teams?{teams:Object.freeze({appId:config.teams.appId,actionSecret:Buffer.from(config.teams.actionSecret),...(destination?{managedDestination:destination}:{})})}:{}),
      ...(config.githubWebhookSecret?{githubWebhookSecret:Buffer.from(config.githubWebhookSecret)}:{}),...(github?{githubManagedDestination:github}:{})});
    this.#store = new PostgresReviewHandoffStore(pool);
    this.#githubBindings = new PostgresGitHubReviewBindingResolver(pool);
    this.#githubManagedBindings=github?new PostgresManagedGitHubReviewBindingResolver(pool,github):undefined;
    this.#teamsKeys = new RemoteTeamsEndorsedKeyResolver();
  }

  async handle(request: IncomingMessage, response: ServerResponse): Promise<boolean> {
    const url = new URL(request.url ?? "/", "http://control.invalid");
    const route = url.pathname;
    if (!["/v1/integrations/slack/approval", "/v1/integrations/github/review", "/v1/integrations/teams/approval"].includes(route)) return false;
    const send = (status: number, value: unknown) => {
      response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" });
      response.end(JSON.stringify(value));
    };
    const browserReviewURL = (handoffId: string) => this.#config.consoleURL
      ? `${this.#config.consoleURL}?mode=live&handoff_id=${encodeURIComponent(handoffId)}` : undefined;
    const handoffResponse = (status: string, handoffId: string) => ({
      status, handoff_id: handoffId, requires_browser_step_up: true, approval_authority: "NONE",
      ...(browserReviewURL(handoffId) ? { review_url: browserReviewURL(handoffId) } : {}),
    });
    if (request.method !== "POST" || url.search) { send(400, { error: "INVALID_PROVIDER_REQUEST" }); return true; }
    try {
      const max = route.includes("github") ? MAX_GITHUB_BODY : route.includes("teams") ? MAX_TEAMS_BODY : MAX_SLACK_BODY;
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of request) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        size += bytes.byteLength;
        if (size > max) throw new Error("PROVIDER_BODY_TOO_LARGE");
        chunks.push(bytes);
      }
      const raw = Buffer.concat(chunks);
      if (route.endsWith("/slack/approval")) {
        if (!this.#config.slack) { send(503, { error: "SLACK_REVIEW_NOT_CONFIGURED" }); return true; }
        const handoff = await acceptSlackReview(raw, request.headers, { ...this.#config.slack }, this.#store, this.#store);
        send(200, handoffResponse("REVIEW_HANDOFF_RECORDED", handoff.providerEventId));
        return true;
      }
      if (route.endsWith("/github/review")) {
        if (!this.#config.githubWebhookSecret) { send(503, { error: "GITHUB_REVIEW_NOT_CONFIGURED" }); return true; }
        const handoff = this.#config.githubManagedDestination
          ?await acceptManagedGitHubReview(raw,request.headers,this.#config.githubWebhookSecret,this.#config.githubManagedDestination,
            this.#githubManagedBindings!,{resolve:(...args)=>this.#store.resolveManaged(...args)},this.#store)
          :await acceptGitHubReview(raw, request.headers, this.#config.githubWebhookSecret,this.#githubBindings, this.#store, this.#store);
        send(202, handoffResponse("REVIEW_HANDOFF_RECORDED", handoff.providerEventId));
        return true;
      }
      if (!this.#config.teams) { send(503, { error: "TEAMS_REVIEW_NOT_CONFIGURED" }); return true; }
      const handoff = await acceptTeamsReview(raw, request.headers.authorization, { appId: this.#config.teams.appId, keys: this.#teamsKeys, ...(this.#config.teams.managedDestination?{managedDestination:this.#config.teams.managedDestination}:{}) },
        this.#config.teams.actionSecret, this.#store, this.#store);
      send(200, handoffResponse("REVIEW_HANDOFF_RECORDED", handoff.providerEventId));
      return true;
    } catch (error) {
      const code = error instanceof Error ? error.message : "PROVIDER_CALLBACK_REJECTED";
      const status = code.includes("REPLAYED") ? 409
        : code.includes("UNAUTHORIZED") || code.includes("NOT_AUTHORIZED") || code.includes("MISMATCH") ? 403
          : code.includes("SIGNATURE") || code.includes("AUTHENTICATION") ? 401
            : code.includes("UNAVAILABLE") || code.includes("NOT_CONFIGURED") ? 503
              : code.includes("TOO_LARGE") ? 413 : 400;
      send(status, { error: code.replace(/[^A-Z0-9_]/g, "").slice(0, 64) || "PROVIDER_CALLBACK_REJECTED" });
      return true;
    }
  }

  async readHandoff(tenantId: string, reviewerPrincipalId: string, providerEventId: string) {
    if (!ID.test(tenantId) || !ID.test(reviewerPrincipalId) || !/^[A-Za-z0-9._:-]{1,256}$/.test(providerEventId)) throw new Error("NOT_FOUND");
    const handoff = await this.#store.readForReviewer(tenantId, reviewerPrincipalId, providerEventId);
    if (!handoff) throw new Error("NOT_FOUND");
    return handoff;
  }
}

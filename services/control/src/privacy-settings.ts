import { createHash, randomUUID } from "node:crypto";
import type { TrustedControlContext } from "./policy-lifecycle.js";

export type PrivacyMode = "LOCAL_ONLY" | "REDACTED_CLOUD" | "FULL_CLOUD";
export type TenantPrivacySettings = Readonly<{
  tenantId: string;
  maximumMode: PrivacyMode;
  fullCloudConsentId: string | null;
  revision: number;
  updatedAt: string | null;
  updatedBy: string | null;
  policyDigest: string;
}>;
export type PrivacySettingsAudit = Readonly<{
  tenantId: string;
  eventId: string;
  actorPrincipalId: string;
  previousMode: PrivacyMode | null;
  nextMode: PrivacyMode;
  previousConsentId: string | null;
  nextConsentId: string | null;
  previousRevision: number;
  nextRevision: number;
  occurredAt: string;
}>;
export interface PrivacySettingsStore {
  get(tenantId: string): Promise<TenantPrivacySettings | undefined>;
  compareAndSet(next: TenantPrivacySettings, expectedRevision: number, audit: PrivacySettingsAudit): Promise<TenantPrivacySettings>;
}

const modes: readonly PrivacyMode[] = ["LOCAL_ONLY", "REDACTED_CLOUD", "FULL_CLOUD"];
const safeId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const iso = (value: string) => /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) && Number.isFinite(Date.parse(value));
const error = (code: string) => new Error(code);

export function privacyPolicyDigest(tenantId: string, maximumMode: PrivacyMode, fullCloudConsentId: string | null, revision: number) {
  const canonical = JSON.stringify({ full_cloud_consent_id: fullCloudConsentId, maximum_mode: maximumMode, revision, tenant_id: tenantId });
  return `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
}

function authorizeRead(actor: TrustedControlContext) {
  if (!actor || !safeId.test(actor.tenantId) || !safeId.test(actor.principalId)
    || (!actor.roles.has("console_reader") && !actor.roles.has("privacy_admin"))) throw error("FORBIDDEN");
}

function view(tenantId: string, maximumMode: PrivacyMode, fullCloudConsentId: string | null, revision: number, updatedAt: string | null, updatedBy: string | null): TenantPrivacySettings {
  return Object.freeze({ tenantId, maximumMode, fullCloudConsentId, revision, updatedAt, updatedBy, policyDigest: privacyPolicyDigest(tenantId, maximumMode, fullCloudConsentId, revision) });
}

export class PrivacySettingsService {
  readonly defaultProcessingMode: PrivacyMode;
  constructor(private readonly store: PrivacySettingsStore, private readonly clock: () => string = () => new Date().toISOString(), defaultProcessingMode: string = "FULL_CLOUD") {
    if (!modes.includes(defaultProcessingMode as PrivacyMode)) throw error("INVALID_DEFAULT_PROCESSING_MODE");
    this.defaultProcessingMode = defaultProcessingMode as PrivacyMode;
  }

  async get(actor: TrustedControlContext): Promise<TenantPrivacySettings> {
    authorizeRead(actor);
    return this.getForTenant(actor.tenantId);
  }

  /** Only call after tenant identity has been resolved by the Rust workload verifier. */
  async getForTenant(tenantId: string): Promise<TenantPrivacySettings> {
    if (!safeId.test(tenantId)) throw error("INVALID_TENANT_CONTEXT");
    const stored = await this.store.get(tenantId);
    return stored ? view(stored.tenantId, stored.maximumMode, stored.fullCloudConsentId, stored.revision, stored.updatedAt, stored.updatedBy)
      : view(tenantId, "LOCAL_ONLY", null, 0, null, null);
  }

  async update(actor: TrustedControlContext, input: Readonly<{ maximumMode: unknown; fullCloudConsentId: unknown; fullCloudConsentConfirmed?: unknown; expectedRevision: unknown; expectedPolicyDigest?: unknown }>): Promise<TenantPrivacySettings> {
    if (!actor || !safeId.test(actor.tenantId) || !safeId.test(actor.principalId) || !actor.roles.has("privacy_admin")) throw error("FORBIDDEN");
    if (!modes.includes(input.maximumMode as PrivacyMode)) throw error("INVALID_PRIVACY_MODE");
    if (!Number.isSafeInteger(input.expectedRevision) || (input.expectedRevision as number) < 0) throw error("INVALID_PRIVACY_REVISION");
    if (input.expectedPolicyDigest !== undefined && (typeof input.expectedPolicyDigest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(input.expectedPolicyDigest))) throw error("INVALID_PRIVACY_POLICY_DIGEST");
    const maximumMode = input.maximumMode as PrivacyMode;
    if (input.fullCloudConsentConfirmed !== undefined && typeof input.fullCloudConsentConfirmed !== "boolean") throw error("INVALID_PRIVACY_CONSENT");
    if (input.fullCloudConsentConfirmed === true && maximumMode !== "FULL_CLOUD") throw error("INVALID_CONSENT_ONLY_VALID_FOR_FULL_CLOUD");
    // Explicitly saving the disclosed FULL_CLOUD choice is the consent action.
    // Generate its reference here and retain it with the authenticated actor,
    // exact policy revision/digest and append-only audit. A GET/default is not consent.
    const fullCloudConsentId = input.fullCloudConsentId === null && input.fullCloudConsentConfirmed === true
      ? `consent-${randomUUID()}` : input.fullCloudConsentId;
    if (maximumMode === "FULL_CLOUD") {
      if (typeof fullCloudConsentId !== "string" || !safeId.test(fullCloudConsentId)) throw error("FULL_CLOUD_CONSENT_REQUIRED");
    } else if (fullCloudConsentId !== null) {
      throw error("INVALID_CONSENT_ONLY_VALID_FOR_FULL_CLOUD");
    }
    const expectedRevision = input.expectedRevision as number;
    const now = this.clock();
    if (!iso(now)) throw error("PRIVACY_CLOCK_INVALID");
    const prior = await this.store.get(actor.tenantId);
    const previousMode = prior?.maximumMode ?? "LOCAL_ONLY";
    const previousConsentId = prior?.fullCloudConsentId ?? null;
    if (input.expectedPolicyDigest !== undefined && input.expectedPolicyDigest !== privacyPolicyDigest(actor.tenantId, previousMode, previousConsentId, prior?.revision ?? 0)) throw error("PRIVACY_SETTINGS_REVISION_CONFLICT");
    const nextRevision = expectedRevision + 1;
    if (!Number.isSafeInteger(nextRevision) || nextRevision <= 0) throw error("INVALID_PRIVACY_REVISION");
    const next = view(actor.tenantId, maximumMode, fullCloudConsentId as string | null, nextRevision, now, actor.principalId);
    const audit: PrivacySettingsAudit = Object.freeze({
      tenantId: actor.tenantId,
      eventId: randomUUID(),
      actorPrincipalId: actor.principalId,
      previousMode: prior?.maximumMode ?? null,
      nextMode: maximumMode,
      previousConsentId: prior?.fullCloudConsentId ?? null,
      nextConsentId: fullCloudConsentId as string | null,
      previousRevision: expectedRevision,
      nextRevision,
      occurredAt: now,
    });
    // The database store verifies expectedRevision under a row lock and commits
    // both current settings and append-only audit as one transaction.
    if (prior && prior.revision !== expectedRevision || !prior && expectedRevision !== 0) throw error("PRIVACY_SETTINGS_REVISION_CONFLICT");
    const saved = await this.store.compareAndSet(next, expectedRevision, audit);
    return view(saved.tenantId, saved.maximumMode, saved.fullCloudConsentId, saved.revision, saved.updatedAt, saved.updatedBy);
  }
}

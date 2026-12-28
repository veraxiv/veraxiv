import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { once } from "node:events";
import { test } from "node:test";
import { PrivacySettingsService } from "../dist/privacy-settings.js";
import { createControlServer } from "../dist/server.js";

const actor = (tenantId = "tenant-a", roles = ["privacy_admin"]) => ({ tenantId, principalId: "admin-a", roles: new Set(roles) });
class MemoryPrivacyStore {
  settings = new Map();
  events = [];
  async get(tenantId) { return this.settings.get(tenantId); }
  async compareAndSet(next, expectedRevision, audit) {
    const current = this.settings.get(next.tenantId);
    if ((current?.revision ?? 0) !== expectedRevision) throw new Error("PRIVACY_SETTINGS_REVISION_CONFLICT");
    this.settings.set(next.tenantId, next);
    this.events.push(audit);
    return next;
  }
}

test("privacy settings default to LOCAL_ONLY and only the tenant privacy admin can widen the ceiling", async () => {
  const store = new MemoryPrivacyStore();
  const service = new PrivacySettingsService(store, () => "2026-10-08T00:00:00.000Z");
  const reader = actor("tenant-a", ["console_reader"]);
  assert.equal((await service.get(reader)).maximumMode, "LOCAL_ONLY");
  await assert.rejects(service.update(reader, { maximumMode: "REDACTED_CLOUD", fullCloudConsentId: null, expectedRevision: 0 }), { message: "FORBIDDEN" });
  const saved = await service.update(actor(), { maximumMode: "REDACTED_CLOUD", fullCloudConsentId: null, expectedRevision: 0 });
  assert.equal(saved.maximumMode, "REDACTED_CLOUD");
  assert.equal(saved.revision, 1);
  assert.match(saved.policyDigest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(store.events[0].actorPrincipalId, "admin-a");
});

test("FULL_CLOUD requires a consent reference and each revision appends an immutable audit event", async () => {
  const store = new MemoryPrivacyStore();
  const service = new PrivacySettingsService(store, () => "2026-10-08T00:00:00.000Z");
  await assert.rejects(service.update(actor(), { maximumMode: "FULL_CLOUD", fullCloudConsentId: null, expectedRevision: 0 }), { message: "FULL_CLOUD_CONSENT_REQUIRED" });
  const first = await service.update(actor(), { maximumMode: "FULL_CLOUD", fullCloudConsentId: "consent-tenant-a-2026", expectedRevision: 0 });
  const second = await service.update(actor(), { maximumMode: "LOCAL_ONLY", fullCloudConsentId: null, expectedRevision: 1 });
  assert.deepEqual([first.revision, second.revision], [1, 2]);
  assert.equal(store.events.length, 2);
  assert.deepEqual(store.events.map((item) => [item.previousMode, item.nextMode, item.previousRevision, item.nextRevision]), [
    [null, "FULL_CLOUD", 0, 1], ["FULL_CLOUD", "LOCAL_ONLY", 1, 2],
  ]);
  assert.equal(store.events[0].nextConsentId, "consent-tenant-a-2026");
});

test("settings reject stale revisions, invalid modes, malformed consent IDs, and inconsistent consent", async () => {
  const service = new PrivacySettingsService(new MemoryPrivacyStore(), () => "2026-10-08T00:00:00.000Z");
  await service.update(actor(), { maximumMode: "REDACTED_CLOUD", fullCloudConsentId: null, expectedRevision: 0 });
  await assert.rejects(service.update(actor(), { maximumMode: "FULL_CLOUD", fullCloudConsentId: "consent-a", expectedRevision: 0 }), { message: "PRIVACY_SETTINGS_REVISION_CONFLICT" });
  await assert.rejects(service.update(actor(), { maximumMode: "CLOUD", fullCloudConsentId: null, expectedRevision: 1 }), { message: "INVALID_PRIVACY_MODE" });
  await assert.rejects(service.update(actor(), { maximumMode: "FULL_CLOUD", fullCloudConsentId: "bad consent", expectedRevision: 1 }), { message: "FULL_CLOUD_CONSENT_REQUIRED" });
  await assert.rejects(service.update(actor(), { maximumMode: "LOCAL_ONLY", fullCloudConsentId: "consent-a", expectedRevision: 1 }), { message: "INVALID_CONSENT_ONLY_VALID_FOR_FULL_CLOUD" });
});

test("tenant privacy digest matches the shared Python/TypeScript contract fixture", async () => {
  const fixture = JSON.parse(readFileSync(new URL("../../../tests/fixtures/privacy-policy-v1.json", import.meta.url), "utf8"));
  const service = new PrivacySettingsService(new MemoryPrivacyStore(), () => fixture.updated_at);
  const value = await service.update({ tenantId: fixture.tenant_id, principalId: fixture.updated_by, roles: new Set(["privacy_admin"]) }, {
    maximumMode: fixture.maximum_mode, fullCloudConsentId: fixture.full_cloud_consent_id, expectedRevision: 0,
  });
  assert.equal(value.policyDigest, fixture.policy_digest);
});

test("HTTP privacy settings derive tenant and actor from authentication and reject selectors/extra body fields", async (t) => {
  const store = new MemoryPrivacyStore();
  const settings = new PrivacySettingsService(store, () => "2026-10-08T00:00:00.000Z");
  let currentActor = actor();
  const server = createControlServer({}, { authenticate: async () => currentActor }, undefined, undefined, undefined, undefined, undefined, settings);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const initial = await fetch(`${base}/v1/privacy/settings`);
  assert.equal(initial.status, 200);
  assert.equal((await initial.json()).maximum_mode, "LOCAL_ONLY");
  const selected = await fetch(`${base}/v1/privacy/settings?tenant_id=tenant-b`);
  assert.equal(selected.status, 400);
  const extra = await fetch(`${base}/v1/privacy/settings`, { method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify({ maximum_mode: "REDACTED_CLOUD", full_cloud_consent_id: null, expected_revision: 0, tenant_id: "tenant-b" }) });
  assert.equal(extra.status, 400);
  currentActor = actor("tenant-b");
  const update = await fetch(`${base}/v1/privacy/settings`, { method: "PUT", headers: { "content-type": "application/json" },
    body: JSON.stringify({ maximum_mode: "FULL_CLOUD", full_cloud_consent_id: "consent-b", expected_revision: 0 }) });
  assert.equal(update.status, 200);
  assert.equal((await update.json()).maximum_mode, "FULL_CLOUD");
  assert.equal((await settings.get(actor("tenant-a"))).maximumMode, "LOCAL_ONLY");
});

test('setup preference defaults to Full cloud without fabricating saved consent',async()=>{const service=new PrivacySettingsService(new MemoryPrivacyStore());assert.equal(service.defaultProcessingMode,'FULL_CLOUD');const value=await service.get(actor());assert.equal(value.maximumMode,'LOCAL_ONLY');assert.equal(value.fullCloudConsentId,null);assert.equal(value.revision,0);});
test('operator setup preference is configurable and rejects unknown values',()=>{for(const mode of ['FULL_CLOUD','REDACTED_CLOUD','LOCAL_ONLY'])assert.equal(new PrivacySettingsService(new MemoryPrivacyStore(),undefined,mode).defaultProcessingMode,mode);assert.throws(()=>new PrivacySettingsService(new MemoryPrivacyStore(),undefined,'INVALID'),{message:'INVALID_DEFAULT_PROCESSING_MODE'});});
test('explicit full-cloud confirmation creates an audited server consent',async()=>{const store=new MemoryPrivacyStore(),service=new PrivacySettingsService(store);const value=await service.update(actor(),{maximumMode:'FULL_CLOUD',fullCloudConsentId:null,fullCloudConsentConfirmed:true,expectedRevision:0});assert.match(value.fullCloudConsentId,/^consent-/);assert.equal(store.events[0].nextConsentId,value.fullCloudConsentId);assert.equal(value.updatedBy,'admin-a');});
test('full-cloud confirmation cannot accompany another processing mode',async()=>{const service=new PrivacySettingsService(new MemoryPrivacyStore());for(const mode of ['REDACTED_CLOUD','LOCAL_ONLY'])await assert.rejects(service.update(actor(),{maximumMode:mode,fullCloudConsentId:null,fullCloudConsentConfirmed:true,expectedRevision:0}));});
test('changing setup default preserves saved processing policy',async()=>{const store=new MemoryPrivacyStore();await new PrivacySettingsService(store).update(actor(),{maximumMode:'REDACTED_CLOUD',fullCloudConsentId:null,expectedRevision:0});const service=new PrivacySettingsService(store,undefined,'FULL_CLOUD');assert.equal((await service.get(actor())).maximumMode,'REDACTED_CLOUD');assert.equal(store.events.length,1);});

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { buildIncidentExport, verifyIncidentExport } from '../dist/incident-export.js';
import { InMemoryOperationalStore, OperationalConsoleService } from '../dist/operations.js';
import { createControlServer } from '../dist/server.js';

const tenantId = 'tenant-a';
const incident = {
  tenantId, id: 'inc-11111111-1111-4111-8111-111111111111', actionId: 'action-1', actionVersion: 1,
  version: 2, status: 'ACKNOWLEDGED', summary: 'SECRET-CANARY summary', expectedState: { secret: 'SECRET-CANARY expected' },
  observedState: { secret: 'SECRET-CANARY observed' }, openedAt: '2026-10-08T00:00:00.000Z', updatedAt: '2026-10-08T00:01:00.000Z',
};
const action = {
  tenantId, actionId: 'action-1', version: 1, principalId: 'principal-a', actionDigest: `sha256:${'a'.repeat(64)}`,
  riskTier: 'R2', decision: 'DENY', reasonCodes: ['POLICY_DENIED'], execution: 'NOT_STARTED', reconciliation: 'NOT_STARTED',
  assurance: 'local', receiptStatus: 'ISSUED', logStatus: 'COMMITTED', expectedState: { secret: 'SECRET-CANARY action' },
  observedAt: '2026-10-08T00:00:00.000Z',
};
const timeline = [
  { tenantId, eventId: 'event-open', actorPrincipalId: 'responder-a', objectType: 'incident', objectId: incident.id, objectVersion: 1, operation: 'OPEN', occurredAt: incident.openedAt },
  { tenantId, eventId: 'event-ack', actorPrincipalId: 'responder-b', objectType: 'incident', objectId: incident.id, objectVersion: 2, operation: 'ACKNOWLEDGE', occurredAt: incident.updatedAt },
];
const receipt = {
  receiptId: 'receipt-1', actionId: 'action-1', actionDigest: action.actionDigest, receiptDigest: `sha256:${'b'.repeat(64)}`,
  logId: 'log-a', treeSize: 3, appendedAt: '2026-10-08T00:02:00.000Z', status: 'VERIFIED_UNDER_POLICY',
  bundle: { receipt: { payload: { tenant_id: tenantId, kind: 'execution-receipt' } }, inclusion: { proof: 'proof-bytes' } },
};
const input = (overrides = {}) => ({ tenantId, generatedAt: '2026-10-08T00:03:00.000Z', incident, action, timeline, receipts: [receipt], ...overrides });
const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object' ? `{${Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(',')}}`
    : JSON.stringify(value);
const domainDigest = (domain, value) => `sha256:${createHash('sha256').update(`veraxiv:${domain}:v1\0`).update(canonical(value)).digest('hex')}`;
const repin = (bundle) => domainDigest('incident-export-manifest', bundle);

test('export allowlists incident/action fields, includes opted-in proof bytes, and verifies against pinned root', () => {
  const bundle = buildIncidentExport(input(), true);
  assert.equal(bundle.completeness, 'COMPLETE');
  assert.equal(bundle.receipts[0].disclosure, 'INCLUDED');
  assert.deepEqual(verifyIncidentExport(tenantId, bundle), { status: 'UNPINNED', root_pinned: false, diagnostics: ['EXPECTED_ROOT_REQUIRED'] });
  assert.equal(verifyIncidentExport(tenantId, bundle, bundle.manifest_digest).status, 'VERIFIED');
  assert.doesNotMatch(JSON.stringify(bundle), /SECRET-CANARY/);
});

test('default export explicitly redacts proof bytes and cannot imply complete verification', () => {
  const bundle = buildIncidentExport(input());
  assert.equal(bundle.receipts[0].disclosure, 'REDACTED');
  assert.equal(bundle.completeness, 'INCOMPLETE');
  const checked = verifyIncidentExport(tenantId, bundle, bundle.manifest_digest);
  assert.equal(checked.status, 'INCOMPLETE');
  assert.ok(bundle.redactions.includes('receipts.receipt-1.proof'));
});

test('tampering with a disclosed immutable object invalidates the pinned export', () => {
  const bundle = buildIncidentExport(input(), true);
  const changed = structuredClone(bundle);
  changed.incident.object.status = 'RESOLVED';
  assert.equal(verifyIncidentExport(tenantId, changed, bundle.manifest_digest).status, 'INVALID');
});

test('missing action projection is incomplete rather than a successful proof', () => {
  const bundle = buildIncidentExport(input({ action: undefined }), true);
  assert.equal(bundle.action.status, 'UNAVAILABLE');
  assert.equal(bundle.completeness, 'INCOMPLETE');
  assert.equal(verifyIncidentExport(tenantId, bundle, bundle.manifest_digest).status, 'INCOMPLETE');
});

test('unavailable receipt proof is retained as an explicit missing disclosure', () => {
  const unavailable = { ...receipt, status: 'UNAVAILABLE', bundle: undefined };
  const bundle = buildIncidentExport(input({ receipts: [unavailable] }), true);
  assert.equal(bundle.receipts[0].disclosure, 'UNAVAILABLE');
  assert.equal(verifyIncidentExport(tenantId, bundle, bundle.manifest_digest).status, 'INCOMPLETE');
});

test('cross-tenant sources and a verifier tenant mismatch are rejected', () => {
  assert.throws(() => buildIncidentExport(input({ tenantId: 'tenant-b' })), /INCIDENT_EXPORT_SCOPE_INVALID/);
  const bundle = buildIncidentExport(input(), true);
  assert.equal(verifyIncidentExport('tenant-b', bundle, bundle.manifest_digest).status, 'INVALID');
});

test('timeline gaps are rejected rather than silently exporting partial history', () => {
  assert.throws(() => buildIncidentExport(input({ timeline: [timeline[1]] })), /INCIDENT_EXPORT_TIMELINE_GAP/);
});

test('source timeline scope mismatch and receipt truncation fail closed', () => {
  assert.throws(() => buildIncidentExport(input({ timeline: [...timeline, { ...timeline[0], tenantId: 'tenant-b' }] })), /INCIDENT_EXPORT_TIMELINE_SCOPE_INVALID/);
  assert.throws(() => buildIncidentExport(input({ receipts: Array.from({ length: 101 }, (_, index) => ({ ...receipt, receiptId: `receipt-${index}` })) }), true), /INCIDENT_EXPORT_RECEIPT_LIMIT/);
});

test('offline verifier independently rejects a false COMPLETE claim even with a recomputed manifest', () => {
  const bundle = structuredClone(buildIncidentExport(input(), true));
  bundle.timeline.entries = [];
  bundle.timeline.digest = `sha256:${createHash('sha256').update('veraxiv:incident-export-object:v1\0').update(canonical([])).digest('hex')}`;
  bundle.completeness = 'COMPLETE';
  const { manifest_digest: _oldDigest, ...unsigned } = bundle;
  bundle.manifest_digest = repin(unsigned);
  const result = verifyIncidentExport(tenantId, bundle, bundle.manifest_digest);
  assert.equal(result.status, 'INVALID');
  assert.ok(result.diagnostics.includes('COMPLETENESS_CLAIM_INVALID'));
});

test('offline verifier rejects extension fields and proof bytes not marked verified-under-policy', () => {
  const withSecretExtension = structuredClone(buildIncidentExport(input(), true));
  withSecretExtension.observed_state = { token: 'DO-NOT-EXPORT' };
  const { manifest_digest: _extensionDigest, ...extensionUnsigned } = withSecretExtension;
  withSecretExtension.manifest_digest = repin(extensionUnsigned);
  assert.ok(verifyIncidentExport(tenantId, withSecretExtension, withSecretExtension.manifest_digest).diagnostics.includes('EXPORT_FIELDS_INVALID'));

  const mislabeledProof = structuredClone(buildIncidentExport(input(), true));
  const { digest: _receiptDigest, ...receiptContent } = mislabeledProof.receipts[0];
  const changedReceipt = { ...receiptContent, status: 'INVALID' };
  const changedItem = { ...changedReceipt, digest: domainDigest('incident-export-object', changedReceipt) };
  mislabeledProof.receipts[0] = changedItem;
  const { manifest_digest: _proofDigest, ...proofUnsigned } = mislabeledProof;
  mislabeledProof.manifest_digest = repin(proofUnsigned);
  assert.ok(verifyIncidentExport(tenantId, mislabeledProof, mislabeledProof.manifest_digest).diagnostics.includes('UNVERIFIED_PROOF_DISCLOSED'));
});

test('operational export endpoint is responder-only, tenant-bound, redacted by default, and audited', async (t) => {
  const store = new InMemoryOperationalStore();
  const clock = () => '2026-10-08T00:04:00.000Z';
  const service = new OperationalConsoleService(store, clock);
  const ingestor = { tenantId, principalId: 'collector-a', roles: new Set(['operational_ingestor']) };
  const responder = { tenantId, principalId: 'responder-a', roles: new Set(['incident_responder']) };
  const reader = { tenantId, principalId: 'reader-a', roles: new Set(['console_reader']) };
  const created = await service.ingestVerifiedAction(ingestor, {
    tenantId, actionId: 'action-1', version: 1, principalId: 'principal-a', actionDigest: `sha256:${'a'.repeat(64)}`,
    riskTier: 'R2', decision: 'DENY', reasonCodes: ['POLICY_DENIED'], execution: 'NOT_STARTED', reconciliation: 'DRIFT_DETECTED',
    assurance: 'local', receiptStatus: 'ISSUED', logStatus: 'COMMITTED', expectedState: { secret: 'SECRET-CANARY' },
    observedState: { secret: 'SECRET-CANARY-CHANGED' }, observedAt: '2026-10-08T00:00:00.000Z',
  });
  await assert.rejects(service.exportIncident(reader, created.id), /FORBIDDEN/);
  const server = createControlServer({}, { authenticate: async () => responder }, service);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}/v1/incidents/${created.id}/export`;
  const response = await fetch(url);
  assert.equal(response.status, 200);
  const exported = await response.json();
  assert.equal(exported.tenant_id, tenantId);
  assert.equal(exported.completeness, 'INCOMPLETE');
  assert.doesNotMatch(JSON.stringify(exported), /SECRET-CANARY/);
  assert.equal(store.incidentExportAudits().length, 1);
  assert.equal(store.incidentExportAudits()[0].manifestDigest, exported.manifest_digest);
  await assert.rejects(service.exportIncident({ ...responder, tenantId: 'tenant-b' }, created.id), /NOT_FOUND/);
});

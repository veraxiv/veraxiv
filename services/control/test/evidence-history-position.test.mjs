import test from "node:test";
import assert from "node:assert/strict";
import {
  evidenceHistoryStart,
  evidenceHistoryDecode,
  evidenceHistoryNext,
} from "../dist/evidence-history-position.js";
import { OperationalConsoleService } from "../dist/operations.js";
const actor = {
  tenantId: "tenant-a",
  principalId: "reader-a",
  roles: new Set(["console_reader"]),
};
const heads = [
  { logId: "log-A", treeSize: 40 },
  { logId: "log-b", treeSize: 10 },
];
const start = () =>
  evidenceHistoryStart(
    "tenant-a",
    "action-1",
    { resource: "api" },
    heads,
    1000,
  );
const next = () =>
  evidenceHistoryNext(start(), { logId: "log-A", treeSize: 16 });
test("history position preserves fixed per-log heads and binds tenant/filter selection", () => {
  const decoded = evidenceHistoryDecode(
    next(),
    "tenant-a",
    "action-1",
    { resource: "api" },
    1001,
  );
  assert.deepEqual(decoded.heads, heads);
  assert.deepEqual(decoded.after, { logId: "log-A", treeSize: 16 });
  assert(Object.isFrozen(decoded.heads[0]));
  for (const [tenant, q, filters] of [
    ["tenant-b", "action-1", { resource: "api" }],
    ["tenant-a", "action-2", { resource: "api" }],
    ["tenant-a", "action-1", { resource: "other" }],
  ])
    assert.throws(
      () => evidenceHistoryDecode(next(), tenant, q, filters, 1001),
      /INVALID_EVIDENCE_CURSOR/,
    );
});
test("history expired noncanonical malformed UTF-8 and duplicate-key cursors are refused", () => {
  assert.throws(() =>
    evidenceHistoryDecode(
      next(),
      "tenant-a",
      "action-1",
      { resource: "api" },
      1300,
    ),
  );
  for (const cursor of [
    next() + "=",
    Buffer.from([0xff]).toString("base64url"),
    Buffer.from('{"tenantId":"tenant-a","tenantId":"tenant-b"}').toString(
      "base64url",
    ),
    "_".repeat(16385),
  ])
    assert.throws(() =>
      evidenceHistoryDecode(
        cursor,
        "tenant-a",
        "action-1",
        { resource: "api" },
        1001,
      ),
    );
});
test("history head count duplicate logs unsafe numeric bounds and unauthorized positions fail closed", () => {
  for (const bad of [
    [
      { logId: "log-A", treeSize: 1 },
      { logId: "log-A", treeSize: 2 },
    ],
    [{ logId: "log-A", treeSize: 0 }],
    [{ logId: "log-A", treeSize: Number.MAX_SAFE_INTEGER + 1 }],
    Array.from({ length: 65 }, (_, i) => ({ logId: `log-${i}`, treeSize: 1 })),
  ])
    assert.throws(() => evidenceHistoryStart("tenant-a", "", {}, bad, 1000));
  assert.throws(() =>
    evidenceHistoryNext(start(), { logId: "log-other", treeSize: 1 }),
  );
  assert.throws(() =>
    evidenceHistoryNext(start(), { logId: "log-A", treeSize: 41 }),
  );
  const p = evidenceHistoryDecode(
    next(),
    "tenant-a",
    "action-1",
    { resource: "api" },
    1001,
  );
  assert.throws(() => evidenceHistoryNext(p, { logId: "log-A", treeSize: 16 }));
});
function fixture(rows) {
  const calls = [];
  const store = {
    evidenceHeads: async (tenant) => {
      calls.push(["heads", tenant]);
      return heads;
    },
    listEvidenceHistory: async (...args) => {
      calls.push(args);
      return rows;
    },
  };
  return {
    service: new OperationalConsoleService(store, () =>
      new Date(1000 * 1000).toISOString(),
    ),
    calls,
  };
}
const records = Array.from({ length: 26 }, (_, i) => ({
  receiptId: `receipt-${i}`,
  actionId: "action-1",
  actionDigest: "",
  receiptDigest: "",
  logId: "log-A",
  treeSize: 40 - i,
  appendedAt: new Date(1000 * 1000).toISOString(),
  status: "INVALID",
}));
test("history pages expose exactly 25 results and continue from the last returned immutable position", async () => {
  const { service, calls } = fixture(records);
  const page = await service.evidenceHistory(actor, "action-1", {
    resource: "api",
  });
  assert.equal(page.records.length, 25);
  assert.equal(page.records.at(-1).treeSize, 16);
  const cursor = evidenceHistoryDecode(
    page.nextCursor,
    "tenant-a",
    "action-1",
    { resource: "api" },
    1001,
  );
  assert.equal(cursor.after.treeSize, 16);
  assert.equal(calls[1][0], actor.tenantId);
  assert.equal(calls[1][2], 26);
  assert(page.records.every((row) => row.status === "INVALID"));
});
test("history unauthorized readers selector injection and unconfigured sources cannot query a store", async () => {
  const { service, calls } = fixture(records);
  await assert.rejects(
    service.evidenceHistory({ ...actor, roles: new Set() }, "", {}),
  );
  await assert.rejects(
    service.evidenceHistory(actor, "", { tenantId: "tenant-b" }),
  );
  assert.equal(calls.length, 0);
  await assert.rejects(
    new OperationalConsoleService({}).evidenceHistory(actor),
    /EVIDENCE_HISTORY_UNAVAILABLE/,
  );
});
test("history source rows outside the snapshot duplicate or reversed positions cannot fabricate a next page", async () => {
  for (const rows of [
    [{ ...records[0], logId: "not-in-snapshot" }],
    [records[0], records[0]],
    [records[1], records[0]],
  ])
    await assert.rejects(
      fixture(rows).service.evidenceHistory(actor),
      /EVIDENCE_HISTORY_UNAVAILABLE/,
    );
});

test("HTTP history route authenticates and rejects duplicate cursors and tenant selectors", async (t) => {
  const { createControlServer } = await import("../dist/server.js");
  const { service } = fixture(records);
  const server = createControlServer(
    {},
    {
      authenticate: async (request) =>
        request.headers.authorization === "reader"
          ? actor
          : { ...actor, roles: new Set() },
    },
    service,
  );
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/v1/evidence/history`;
  assert.equal((await fetch(url)).status, 403);
  const first = await fetch(url, { headers: { authorization: "reader" } });
  assert.equal(first.status, 200);
  const page = await first.json();
  assert.equal(page.records.length, 25);
  assert(page.nextCursor);
  for (const suffix of [
    "?tenantId=tenant-b",
    "?cursor=a&cursor=b",
    "?cursor=invalid",
  ]) {
    const response = await fetch(url + suffix, {
      headers: { authorization: "reader" },
    });
    assert.equal(response.status, 400);
  }
});

import test from "node:test";
import assert from "node:assert/strict";
import {
  actionHistoryStart,
  actionHistoryDecode,
  actionHistoryNext,
} from "../dist/action-history-position.js";
import { OperationalConsoleService } from "../dist/operations.js";
const now = "2026-10-11T00:00:00.000Z";
const actor = {
  tenantId: "tenant-a",
  principalId: "reader-a",
  roles: new Set(["console_reader"]),
};
export const snapshot = (
  version,
  tenantId = "tenant-a",
  actionId = "action-a",
) => ({
  tenantId,
  actionId,
  version,
  principalId: "principal-a",
  actionDigest: `sha256:${"a".repeat(64)}`,
  riskTier: "R3",
  decision: "ALLOW",
  reasonCodes: ["POLICY_MATCH"],
  execution: "EXECUTED",
  reconciliation: "VERIFIED",
  assurance: "MANAGED_EXECUTION",
  receiptStatus: "ISSUED",
  logStatus: "COMMITTED",
  observedAt: now,
});
test("version continuation preserves head and tenant/action binding", () => {
  const position = actionHistoryStart("tenant-a", "action-a", 50, now),
    cursor = actionHistoryNext(position, 26);
  assert.deepEqual(actionHistoryDecode(cursor, "tenant-a", "action-a", now), {
    ...position,
    before: 26,
  });
  for (const [tenant, action] of [
    ["tenant-b", "action-a"],
    ["tenant-a", "action-b"],
  ])
    assert.throws(() => actionHistoryDecode(cursor, tenant, action, now));
  assert.throws(() =>
    actionHistoryDecode(
      cursor,
      "tenant-a",
      "action-a",
      "2026-10-11T00:05:00.000Z",
    ),
  );
});
test("version cursors reject duplicate keys invalid UTF8 extra fields and noncanonical encoding", () => {
  const p = actionHistoryStart("tenant-a", "action-a", 50, now);
  const texts = [
    JSON.stringify({ ...p, head: 0 }),
    JSON.stringify({ ...p, before: 51 }),
    JSON.stringify({ ...p, extra: 1 }),
    JSON.stringify(p).replace('"head":50', '"head":50,"head":49'),
  ];
  for (const value of texts)
    assert.throws(() =>
      actionHistoryDecode(
        Buffer.from(value).toString("base64url"),
        "tenant-a",
        "action-a",
        now,
      ),
    );
  for (const cursor of [
    Buffer.from([0xff]).toString("base64url"),
    "=",
    Buffer.from(JSON.stringify(p)).toString("base64url") + "=",
    "a".repeat(2049),
  ])
    assert.throws(() =>
      actionHistoryDecode(cursor, "tenant-a", "action-a", now),
    );
});
test("recorded versions paginate without incorporating later snapshots", async () => {
  const rows = Array.from({ length: 50 }, (_, i) => snapshot(i + 1));
  const service = new OperationalConsoleService(
    {
      actionHistoryHead: async () => rows.length,
      listActionHistory: async (_t, _a, p) =>
        rows
          .filter(
            (r) =>
              r.version <= p.head &&
              (p.before === null || r.version < p.before),
          )
          .reverse()
          .slice(0, 26),
    },
    () => now,
  );
  const first = await service.actionHistory(actor, "action-a");
  assert.equal(first.records.length, 25);
  assert.equal(first.records[0].version, 50);
  rows.push(snapshot(51));
  const second = await service.actionHistory(
    actor,
    "action-a",
    first.nextCursor,
  );
  assert.equal(second.records[0].version, 25);
  assert.equal(second.records.at(-1).version, 1);
  assert.equal(second.nextCursor, null);
  assert.equal(
    (await service.actionHistory(actor, "action-a")).records[0].version,
    51,
  );
});
test("unauthorized readers and missing history sources fail before storage use", async () => {
  const service = new OperationalConsoleService(
    {
      actionHistoryHead: async () => {
        throw new Error("STORAGE_CALLED");
      },
    },
    () => now,
  );
  await assert.rejects(
    service.actionHistory({ ...actor, roles: new Set() }, "action-a"),
    /FORBIDDEN/,
  );
  await assert.rejects(
    service.actionHistory(actor, "../action"),
    /INVALID_ACTION_ID/,
  );
  await assert.rejects(
    service.actionHistory(actor, "action-a"),
    /ACTION_HISTORY_UNAVAILABLE/,
  );
  const missing = new OperationalConsoleService(
    {
      actionHistoryHead: async () => undefined,
      listActionHistory: async () => {
        throw new Error("STORAGE_CALLED");
      },
    },
    () => now,
  );
  await assert.rejects(missing.actionHistory(actor, "action-a"), /NOT_FOUND/);
});
test("substituted duplicate unordered or out-of-head rows are rejected", async () => {
  for (const rows of [
    [snapshot(6)],
    [snapshot(5, "tenant-b")],
    [snapshot(5, "tenant-a", "other")],
    [snapshot(5), snapshot(5)],
    [snapshot(4), snapshot(5)],
  ]) {
    const service = new OperationalConsoleService(
      { actionHistoryHead: async () => 5, listActionHistory: async () => rows },
      () => now,
    );
    await assert.rejects(
      service.actionHistory(actor, "action-a"),
      /ACTION_HISTORY_UNAVAILABLE/,
    );
  }
});
test("response objects do not share nested stored arrays", async () => {
  const row = snapshot(1),
    service = new OperationalConsoleService(
      {
        actionHistoryHead: async () => 1,
        listActionHistory: async () => [row],
      },
      () => now,
    );
  const page = await service.actionHistory(actor, "action-a");
  row.reasonCodes.push("CHANGED");
  assert.deepEqual(page.records[0].reasonCodes, ["POLICY_MATCH"]);
  assert.equal(page.source, "RECORDED_ACTION_SNAPSHOTS");
});
test("HTTP action history requires current reader authority and closed selectors", async (t) => {
  const { createControlServer } = await import("../dist/server.js");
  const rows = Array.from({ length: 30 }, (_, n) => snapshot(n + 1));
  const service = new OperationalConsoleService(
    {
      actionHistoryHead: async () => 30,
      listActionHistory: async (_t, _a, p) =>
        rows
          .filter(
            (r) =>
              r.version <= p.head &&
              (p.before === null || r.version < p.before),
          )
          .slice()
          .reverse()
          .slice(0, 26),
    },
    () => now,
  );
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
  const url = `http://127.0.0.1:${server.address().port}/v1/actions/action-a/history`,
    headers = { authorization: "reader" };
  assert.equal((await fetch(url)).status, 403);
  const response = await fetch(url, { headers });
  assert.equal(response.status, 200);
  const page = await response.json();
  assert.equal(page.records.length, 25);
  assert.equal(
    (
      await (
        await fetch(`${url}?cursor=${page.nextCursor}`, { headers })
      ).json()
    ).records.length,
    5,
  );
  for (const suffix of [
    "?tenantId=tenant-b",
    "?cursor=x&cursor=y",
    "?cursor=bad",
  ])
    assert.equal((await fetch(url + suffix, { headers })).status, 400);
});

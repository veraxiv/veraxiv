import test from "node:test";
import assert from "node:assert/strict";
import { ApprovalDeliveryWorker } from "../dist/approval-delivery-worker.js";
const lease = {
  tenantId: "tenant-a",
  jobId: "job",
  leaseId: "lease",
  installationId: "installed",
  installationGeneration: 1,
  claims: { action_id: "action" },
};
function fixture(options = {}) {
  const calls = [];
  const store = {
    claim: async () => {
      calls.push("claim");
      return options.idle ? null : lease;
    },
    begin: async () => {
      calls.push("begin");
      if (options.beginError) throw Error("uncertain commit");
      return !options.stale;
    },
    finish: async (_lease, result) => {
      calls.push(result.status);
      if (options.finishError) throw Error("uncertain commit");
    },
  };
  const preparation = {
    prepare: async (current) => {
      calls.push("prepare");
      assert.equal(current, lease);
      if (options.prepareError) throw Error("unverified");
      return {
        send: async (claims) => {
          calls.push("send");
          assert.equal(claims, lease.claims);
          if (options.sendError) throw Error("response lost");
          return {
            status: options.result ?? "SENT",
            approvalAuthority: "NONE",
            channelId: "C123",
            messageId: "100.1",
          };
        },
        dispose: () => calls.push("dispose"),
      };
    },
  };
  return { worker: new ApprovalDeliveryWorker(store, preparation), calls };
}
test("worker persists dispatch boundary before one exact-context send", async () => {
  const { worker, calls } = fixture();
  assert.equal(await worker.deliver("tenant-a", "job"), "SENT");
  assert.deepEqual(calls, [
    "claim",
    "prepare",
    "begin",
    "send",
    "SENT",
    "dispose",
  ]);
});
test("no lease produces no preparation or provider call", async () => {
  const { worker, calls } = fixture({ idle: true });
  assert.equal(await worker.deliver("tenant-a", "job"), "IDLE");
  assert.deepEqual(calls, ["claim"]);
});
test("failed native signature/current context preparation cannot send", async () => {
  const { worker, calls } = fixture({ prepareError: true });
  assert.equal(await worker.deliver("tenant-a", "job"), "DEFERRED");
  assert.deepEqual(calls, ["claim", "prepare"]);
});
test("stale installation/context and uncertain begin commits cannot send", async () => {
  for (const options of [{ stale: true }, { beginError: true }]) {
    const { worker, calls } = fixture(options);
    assert.equal(await worker.deliver("tenant-a", "job"), "DEFERRED");
    assert.deepEqual(calls, ["claim", "prepare", "begin", "dispose"]);
  }
});
test("response loss records unknown exactly once without retry", async () => {
  const { worker, calls } = fixture({ sendError: true });
  assert.equal(await worker.deliver("tenant-a", "job"), "OUTCOME_UNKNOWN");
  assert.deepEqual(calls, [
    "claim",
    "prepare",
    "begin",
    "send",
    "OUTCOME_UNKNOWN",
    "dispose",
  ]);
});
test("lost completion is unknown and explicit rejection stays rejected", async () => {
  for (const [options, result] of [
    [{ finishError: true }, "OUTCOME_UNKNOWN"],
    [{ result: "REJECTED" }, "REJECTED"],
  ]) {
    const { worker, calls } = fixture(options);
    assert.equal(await worker.deliver("tenant-a", "job"), result);
    assert.equal(calls.filter((x) => x === "send").length, 1);
    assert.equal(calls.at(-1), "dispose");
  }
});

import type { ApprovalDeliveryLease } from "./approval-delivery-store.js";
import type { SlackDeliveryResult } from "./slack-review-delivery.js";
export interface ApprovalDeliveryRepository {
  claim(tenantId: string, jobId: string): Promise<ApprovalDeliveryLease | null>;
  begin(lease: ApprovalDeliveryLease): Promise<boolean>;
  finish(
    lease: ApprovalDeliveryLease,
    result: SlackDeliveryResult,
  ): Promise<void>;
}
export interface VerifiedApprovalDeliveryPreparation {
  /** Must verify the CURRENT native action/decision signatures, policy activation,
   * exact context digest, reviewer eligibility and active installation generation.
   * Return only a sender pinned to that installation's team/bot/channel. Failure
   * leaves the pre-dispatch lease recoverable. A DB row alone is insufficient. */
  prepare(
    lease: ApprovalDeliveryLease,
  ): Promise<{
    send(claims: ApprovalDeliveryLease["claims"]): Promise<SlackDeliveryResult>;
    dispose(): void;
  }>;
}
/** Private orchestration. Requires configured native verified preparation and
 * protected installation lifecycle before activation. */
export class ApprovalDeliveryWorker {
  constructor(
    private readonly store: ApprovalDeliveryRepository,
    private readonly preparation: VerifiedApprovalDeliveryPreparation,
  ) {}
  async deliver(
    tenantId: string,
    jobId: string,
  ): Promise<"IDLE" | "DEFERRED" | "SENT" | "REJECTED" | "OUTCOME_UNKNOWN"> {
    const lease = await this.store.claim(tenantId, jobId);
    if (!lease) return "IDLE";
    let sender: Awaited<
      ReturnType<VerifiedApprovalDeliveryPreparation["prepare"]>
    >;
    try {
      sender = await this.preparation.prepare(lease);
    } catch {
      return "DEFERRED";
    }
    try {
      // Commit the uncertain-send boundary BEFORE any outbound message call.
      // A lost begin commit causes no send and is recovered as unknown.
      try {
        if (!(await this.store.begin(lease))) return "DEFERRED";
      } catch {
        return "DEFERRED";
      }
      let result: SlackDeliveryResult;
      try {
        result = await sender.send(lease.claims);
      } catch {
        result = { status: "OUTCOME_UNKNOWN", approvalAuthority: "NONE" };
      }
      try {
        await this.store.finish(lease, result);
      } catch {
        return "OUTCOME_UNKNOWN";
      }
      return result.status;
    } finally {
      sender.dispose();
    }
  }
}

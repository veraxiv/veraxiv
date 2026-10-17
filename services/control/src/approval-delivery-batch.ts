import type { ApprovalDeliveryTaskResult } from './approval-delivery-task.js';
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export type ApprovalDeliveryBatchResult = Readonly<{
    results: readonly Readonly<{
        actionId: string;
        status: ApprovalDeliveryTaskResult;
    }>[];
    notStarted: number;
}>;
/** Bounded private discovery consumer. Every task still uses the full native
 * pipeline. Cancellation/budget stop new tasks; no in-flight request is recalled. */
export class BoundedApprovalDeliveryBatch {
    #started = false;
    constructor(private readonly task: () => {
        run(action: string): Promise<ApprovalDeliveryTaskResult>;
    }, private readonly clock = () => Date.now()) { }
    async run(input: readonly string[], signal?: AbortSignal): Promise<ApprovalDeliveryBatchResult> {
        if (this.#started || !Array.isArray(input) || input.length > 25 || input.some(v => typeof v !== 'string' || !id.test(v)) || new Set(input).size !== input.length)
            throw new Error('DELIVERY_BATCH_INVALID');
        this.#started = true;
        const actions = Object.freeze([...input]), start = this.clock();
        if (!Number.isSafeInteger(start))
            throw new Error('DELIVERY_BATCH_INVALID');
        const results: Readonly<{
            actionId: string;
            status: ApprovalDeliveryTaskResult;
        }>[] = [];
        for (const actionId of actions) {
            const now = this.clock();
            if (signal?.aborted || !Number.isSafeInteger(now) || now < start || now - start >= 60000)
                break;
            let status: ApprovalDeliveryTaskResult;
            try {
                status = await this.task().run(actionId);
                if (!['IDLE', 'DEFERRED', 'SENT', 'REJECTED', 'OUTCOME_UNKNOWN'].includes(status))
                    status = 'DEFERRED';
            }
            catch {
                status = 'DEFERRED';
            }
            results.push(Object.freeze({ actionId, status }));
        }
        return Object.freeze({ results: Object.freeze(results), notStarted: actions.length - results.length });
    }
}

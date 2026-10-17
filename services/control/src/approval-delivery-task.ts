const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export type ApprovalDeliveryTaskResult = 'IDLE' | 'DEFERRED' | 'SENT' | 'REJECTED' | 'OUTCOME_UNKNOWN';
const unavailable = () => new Error('APPROVAL_DELIVERY_TASK_UNAVAILABLE');
/** One private action task per instance. No retry, polling or action
 * authority. A durable dispatch result is never translated into execution. */
export class SingleApprovalDeliveryTask {
    #started = false;
    #tenant: string;
    #scheduler: {
        enqueue(actionId: string): Promise<string>;
    };
    #worker: {
        deliver(tenant: string, jobId: string): Promise<ApprovalDeliveryTaskResult>;
    };
    constructor(tenant: string, scheduler: {
        enqueue(actionId: string): Promise<string>;
    }, worker: {
        deliver(tenant: string, jobId: string): Promise<ApprovalDeliveryTaskResult>;
    }) { if (!id.test(tenant))
        throw unavailable(); this.#tenant = tenant; this.#scheduler = scheduler; this.#worker = worker; }
    async run(actionId: string): Promise<ApprovalDeliveryTaskResult> {
        if (this.#started || typeof actionId !== 'string' || !id.test(actionId))
            throw unavailable();
        this.#started = true;
        try {
            const job = await this.#scheduler.enqueue(actionId);
            if (typeof job !== 'string' || !id.test(job))
                throw unavailable();
            const result = await this.#worker.deliver(this.#tenant, job);
            if (!['IDLE', 'DEFERRED', 'SENT', 'REJECTED', 'OUTCOME_UNKNOWN'].includes(result))
                throw unavailable();
            return result;
        }
        catch {
            throw unavailable();
        }
    }
}

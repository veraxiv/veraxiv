import { isEntrypoint } from './entrypoint.js';
import { Pool } from 'pg';
import { loadLocalSlackDeliveryConfiguration } from './local-slack-delivery-configuration.js';
import { PostgresApprovalDeliveryStore } from './approval-delivery-store.js';
import { PostgresSlackDeliveryCapture } from './slack-delivery-capture.js';
import { LocalSlackCaptureWitness } from './local-slack-capture-witness.js';
import { NativeSlackReviewScheduler } from './approval-delivery-scheduler.js';
import { ConfiguredNativeSlackDeliveryPreparation, acknowledgeSlackConfiguration } from './approval-delivery-settings.js';
import { ApprovalDeliveryWorker } from './approval-delivery-worker.js';
import { SingleApprovalDeliveryTask } from './approval-delivery-task.js';
import { BoundedApprovalDeliveryBatch, type ApprovalDeliveryBatchResult } from './approval-delivery-batch.js';
const unavailable = () => new Error('LOCAL_SLACK_DELIVERY_UNAVAILABLE');
function configuration() {
    if (process.getuid?.() !== 21059 || process.env.VERAXIV_LOCAL_SLACK_DELIVERY !== 'original-local-review-task')
        throw unavailable();
    const config = loadLocalSlackDeliveryConfiguration('/run/slack-delivery-config/delivery.json');
    delete process.env.VERAXIV_RUNTIME_CONFIGURATION_TRUST_DIRECTORY;
    delete process.env.VERAXIV_CHANNEL_REVIEWER_TRUST_DIRECTORY;
    Object.assign(process.env, config.nativeEnvironment);
    return config;
}
async function runtime<T>(work: (
    store: PostgresApprovalDeliveryStore,
    task: () => SingleApprovalDeliveryTask,
    config: ReturnType<typeof configuration>,
    scheduler: NativeSlackReviewScheduler,
) => Promise<T>): Promise<T> {
    const config = configuration(), pool = new Pool(config.database);
    try {
        const selection = process.env.VERAXIV_LOCAL_SLACK_CAPTURE;
        if (selection !== undefined && selection !== 'continuity-v1') throw unavailable();
        const capture = selection === 'continuity-v1'
            ? new PostgresSlackDeliveryCapture(new LocalSlackCaptureWitness())
            : undefined;
        const store = new PostgresApprovalDeliveryStore(pool, capture), scheduler = new NativeSlackReviewScheduler(store, config.profile, config.assertionSource, config.identitySource, config.gatewaySocket);
        const preparation = new ConfiguredNativeSlackDeliveryPreparation(store, [config.profile], config.assertionSource, config.identitySource, config.gatewaySocket, fetch, () => Date.now(), o => acknowledgeSlackConfiguration(o, config.assertionSource, config.identitySource));
        const worker = new ApprovalDeliveryWorker(store, preparation);
        return await work(store, () => new SingleApprovalDeliveryTask(config.profile.tenantId, scheduler, worker), config, scheduler);
    }
    catch {
        throw unavailable();
    }
    finally {
        await pool.end();
    }
}
/** Use the native settings and review context to persist a job without dispatch. */
export async function enqueueLocalSlackReview(actionId: string): Promise<string> {
    return runtime(async (_store, _task, _config, scheduler) => scheduler.enqueue(actionId));
}
/** Dedicated private runtime only. Importing starts no process/provider call. */
export async function runLocalSlackDeliveryTask(actionId: string) { if (typeof actionId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId))
    throw unavailable(); return runtime(async (_store, task) => task().run(actionId)); }
export type LocalSlackPendingResult = ApprovalDeliveryBatchResult & Readonly<{
    recovered: Readonly<{
        expired: number;
        unknown: number;
    }>;
}>;
export async function runLocalSlackDeliveryPending(limit: number, signal?: AbortSignal): Promise<LocalSlackPendingResult> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 25)
        throw unavailable();
    return runtime(async (store, task, config) => { const p = config.profile, recovered = await store.recover(p.tenantId, p.installationId, limit); if (signal?.aborted)
        return Object.freeze({ recovered, results: Object.freeze([]), notStarted: 0 }); const ids = await store.discoverPendingReviewActions(p.tenantId, p.installationId, limit), result = await new BoundedApprovalDeliveryBatch(task).run(ids, signal); return Object.freeze({ ...result, recovered }); });
}
/** Explicit optional watch mode: one bounded batch at a time; stop new work on
 * shutdown and let an admitted request finish its existing bounded attempt. */
export async function watchLocalSlackDeliveries(limit: number, signal: AbortSignal, report: (result: LocalSlackPendingResult | null) => void) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 25)
        throw unavailable();
    configuration();
    while (!signal.aborted) {
        try {
            report(await runLocalSlackDeliveryPending(limit, signal));
        }
        catch {
            report(null);
        }
        if (signal.aborted)
            break;
        await new Promise<void>(resolve => { const done = () => { clearTimeout(timer); signal.removeEventListener('abort', done); resolve(); }; const timer = setTimeout(done, 30000); signal.addEventListener('abort', done, { once: true }); if (signal.aborted)
            done(); });
    }
}
function pendingSummary(result: LocalSlackPendingResult) { const counts = { SENT: 0, REJECTED: 0, OUTCOME_UNKNOWN: 0, DEFERRED: 0, IDLE: 0 }; for (const item of result.results)
    counts[item.status]++; return { counts, text: `Approval delivery batch: attempted=${result.results.length} sent=${counts.SENT} rejected=${counts.REJECTED} unknown=${counts.OUTCOME_UNKNOWN} deferred=${counts.DEFERRED} idle=${counts.IDLE} not-started=${result.notStarted} recovered-expired=${result.recovered.expired} recovered-unknown=${result.recovered.unknown}\n` }; }
if (isEntrypoint(import.meta.url, process.argv[1])) {
    const args = process.argv.slice(2), mode = args[0], valid = args.length === 2 && (mode === '--action' || ((mode === '--pending' || mode === '--watch') && /^(?:[1-9]|1[0-9]|2[0-5])$/.test(args[1]!)));
    if (!valid) {
        process.stderr.write('Local approval delivery requires --action ID, --pending LIMIT or --watch LIMIT.\n');
        process.exitCode = 2;
    }
    else {
        try {
            if (mode === '--action') {
                const result = await runLocalSlackDeliveryTask(args[1]!);
                process.stdout.write('Approval delivery: ' + result + '\n');
                process.exitCode = result === 'SENT' || result === 'IDLE' ? 0 : result === 'OUTCOME_UNKNOWN' ? 3 : 2;
            }
            else if (mode === '--pending') {
                const result = await runLocalSlackDeliveryPending(Number(args[1])), summary = pendingSummary(result);
                process.stdout.write(summary.text);
                process.exitCode = summary.counts.OUTCOME_UNKNOWN || result.recovered.unknown ? 3 : summary.counts.DEFERRED || result.notStarted ? 2 : 0;
            }
            else {
                const stop = new AbortController(), cancel = () => stop.abort();
                process.once('SIGTERM', cancel);
                process.once('SIGINT', cancel);
                await watchLocalSlackDeliveries(Number(args[1]), stop.signal, result => process.stdout.write(result ? pendingSummary(result).text : 'Approval delivery batch unavailable.\n'));
            }
        }
        catch {
            process.stderr.write('Local approval delivery unavailable.\n');
            process.exitCode = 2;
        }
    }
}

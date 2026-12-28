import { randomBytes, randomUUID } from "node:crypto";

const ROUTES: ReadonlyArray<readonly [RegExp, string, string]> = [
  [/^\/v1\/actions$/, "POST", "action.propose"],
  [/^\/v1\/actions$/, "GET", "action.state.read"],
  [/^\/v1\/actions\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/evaluate$/, "POST", "policy.evaluate"],
  [/^\/v1\/actions\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/events$/, "GET", "action.events.read"],
  [/^\/v1\/actions\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/review-context$/, "GET", "action.review.read"],
  [/^\/v1\/actions\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/notification-history$/, "GET", "action.notification.history.read"],
  [/^\/v1\/actions\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/collect-cloud-run-state$/, "POST", "evidence.cloudrun.collect"],
  [/^\/v1\/actions\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, "GET", "action.state.read"],
  [/^\/v1\/approvals(?:\/.*)?$/, "", "approval.workflow"],
  [/^\/v1\/incidents(?:\/.*)?$/, "", "incident.workflow"],
  [/^\/v1\/actions\/receipts\/[^/]+\/import$/, "POST", "receipt.import"],
  [/^\/v1\/policies(?:\/.*)?$/, "", "policy.lifecycle"],
  [/^\/v1\/fleet\/overview$/, "GET", "fleet.overview.read"],
  [/^\/v1\/fleet\/identity-history$/, "GET", "fleet.identity.history.read"],
  [/^\/v1\/integrations\/usage$/, "GET", "integration.usage.read"],
  [/^\/v1\/agents\/enrollment-draft$/, "POST", "agent.enrollment.draft"],
  [/^\/v1\/agents\/revocation-draft$/, "POST", "agent.revocation.draft"],
  [/^\/v1\/fleet\/policy-distribution$/, "GET", "fleet.policy.offer"],
  [/^\/v1\/fleet\/privacy-policy$/, "GET", "fleet.privacy.read"],
  [/^\/v1\/observability\/lifecycle$/, "GET", "observability.lifecycle.read"],
];
export function isControlTelemetryEvent(value: unknown): value is string {
  return typeof value === 'string' && (value === 'control.http.request' || ROUTES.some(([, , event]) => event === value));
}
const safeTenant = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const nanos = () => (BigInt(Date.now()) * 1_000_000n).toString();
const hex = (size: number) => randomBytes(size).toString("hex");
const attr = (key: string, value: string | number) => ({ key, value: typeof value === "number" ? { intValue: String(value) } : { stringValue: value } });

export type ControlTelemetryRecord = Readonly<{
  event: string; requestId: string; traceId: string; spanId: string; tenantId?: string; status: number; durationMs: number; startedAtNs: string; endedAtNs: string;
}>;
export type ControlTelemetrySink = Readonly<{ record(record: ControlTelemetryRecord): void }>;

/** Bounded request telemetry; metric dimensions are closed route/status labels only. */
export class ControlTelemetry implements ControlTelemetrySink {
  private readonly queue: ControlTelemetryRecord[] = [];
  private timer: NodeJS.Timeout | undefined;
  private sending = false;
  private dropped = 0;

  constructor(private readonly endpoint: URL, private readonly send: typeof fetch = fetch) {
    if (endpoint.protocol !== "https:" && !(endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname))) throw new Error("OTEL_ENDPOINT_HTTPS_REQUIRED");
    if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash) throw new Error("OTEL_ENDPOINT_INVALID");
  }

  record(input: ControlTelemetryRecord) {
    if (this.queue.length >= 256) { this.dropped += 1; return; }
    const tenantId = typeof input.tenantId === 'string' && !/[\r\n]/.test(input.tenantId) && safeTenant.test(input.tenantId) ? input.tenantId : undefined;
    // Construct a closed record: an invalid tenant or unexpected property must
    // never survive via object spread into telemetry exporters.
    this.queue.push(Object.freeze({ event: input.event, requestId: input.requestId, traceId: input.traceId, spanId: input.spanId,
      ...(tenantId ? { tenantId } : {}), status: input.status, durationMs: input.durationMs,
      startedAtNs: input.startedAtNs, endedAtNs: input.endedAtNs }));
    if (this.queue.length >= 32) void this.flush();
    else if (!this.timer) this.timer = setTimeout(() => { this.timer = undefined; void this.flush(); }, 1000);
  }

  droppedRecords() { return this.dropped; }

  async flush() {
    if (this.sending || this.queue.length === 0) return;
    this.sending = true;
    if (this.timer) { clearTimeout(this.timer); this.timer = undefined; }
    const batch = this.queue.splice(0, 64);
    try {
      await Promise.all([
        this.export("traces", traceBatch(batch)),
        this.export("metrics", metricBatch(batch)),
        this.export("logs", logBatch(batch)),
      ]);
    } finally {
      this.sending = false;
      if (this.queue.length) void this.flush();
    }
  }

  private async export(signal: string, body: unknown) {
    try {
      const target = new URL(`v1/${signal}`, this.endpoint.href.endsWith("/") ? this.endpoint : new URL(`${this.endpoint.href}/`));
      const response = await this.send(target, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(750),
        headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      if (!response.ok) this.dropped += 1;
      void response.body?.cancel();
    } catch { this.dropped += 1; }
  }
}

export function controlTelemetryFromEnvironment(env: NodeJS.ProcessEnv = process.env): ControlTelemetry | undefined {
  const raw = env.VERAXIV_OTEL_EXPORTER_OTLP_ENDPOINT;
  if (!raw) return undefined;
  let endpoint: URL;
  try { endpoint = new URL(raw); } catch { throw new Error("OTEL_ENDPOINT_INVALID"); }
  return new ControlTelemetry(endpoint);
}

export function beginControlTelemetry(request: { method?: string | undefined; url?: string | undefined }, sink?: ControlTelemetrySink): (status: number, tenantId?: string) => void {
  const pathname = new URL(request.url ?? "/", "http://control.invalid").pathname;
  const method = request.method ?? "GET";
  const match = ROUTES.find(([pattern, verb]) => pattern.test(pathname) && (!verb || verb === method));
  const event = match?.[2] ?? "control.http.request";
  const requestId = randomUUID();
  const traceId = hex(16);
  const spanId = hex(8);
  const startedAtNs = nanos();
  const start = process.hrtime.bigint();
  let finished = false;
  return (status, tenantId) => {
    if (finished) return;
    finished = true;
    const endedAtNs = nanos();
    const durationMs = Number(process.hrtime.bigint() - start) / 1_000_000;
    sink?.record({ event, requestId, traceId, spanId, ...(tenantId ? { tenantId } : {}), status, durationMs, startedAtNs, endedAtNs });
  };
}

function span(record: ControlTelemetryRecord) {
  const statusCode = record.status >= 500 ? 2 : record.status >= 400 ? 2 : 1;
  const attributes = [attr("http.route", record.event), attr("http.response.status_code", record.status), attr("request.id", record.requestId)];
  if (record.tenantId) attributes.push(attr("tenant.id", record.tenantId));
  if (record.status >= 500) attributes.push(attr("error.type", "SERVER_ERROR"));
  return { traceId: record.traceId, spanId: record.spanId, name: record.event, kind: 2, startTimeUnixNano: record.startedAtNs,
    endTimeUnixNano: record.endedAtNs, attributes, status: { code: statusCode } };
}
function resource() { return { attributes: [attr("service.name", "veraxiv-control")] }; }
function scope() { return { name: "veraxiv.control", version: "0.1.0" }; }
function traceBatch(records: readonly ControlTelemetryRecord[]) {
  return { resourceSpans: [{ resource: resource(), scopeSpans: [{ scope: scope(), spans: records.map(span) }] }] };
}
function logBatch(records: readonly ControlTelemetryRecord[]) {
  return { resourceLogs: [{ resource: resource(), scopeLogs: [{ scope: scope(), logRecords: records.map((record) => ({
    timeUnixNano: record.endedAtNs, observedTimeUnixNano: record.endedAtNs,
    severityNumber: record.status >= 500 ? 17 : record.status >= 400 ? 13 : 9,
    severityText: record.status >= 500 ? "ERROR" : record.status >= 400 ? "WARN" : "INFO",
    body: { stringValue: record.event }, attributes: span(record).attributes, traceId: record.traceId, spanId: record.spanId,
  })) }] }] };
}
function metricBatch(records: readonly ControlTelemetryRecord[]) {
  const groups = new Map<string, ControlTelemetryRecord[]>();
  for (const record of records) {
    const key = `${record.event}:${Math.floor(record.status / 100)}`;
    const group = groups.get(key) ?? [];
    group.push(record); groups.set(key, group);
  }
  const bounds = [0.005, 0.01, 0.05, 0.1, 0.5, 1, 5];
  const sums = [...groups.entries()].map(([key, group]) => {
    const [event, code] = key.split(":");
    const attributes = [attr("http.route", event!), attr("http.status_class", code!)];
    const counts = Array(bounds.length + 1).fill(0) as number[];
    let sum = 0;
    for (const item of group) { sum += item.durationMs / 1000; const bucket = bounds.findIndex((bound) => item.durationMs / 1000 <= bound); counts[bucket < 0 ? bounds.length : bucket]! += 1; }
    return { attributes, count: String(group.length), sum, explicitBounds: bounds, bucketCounts: counts.map(String), min: Math.min(...group.map((item) => item.durationMs / 1000)), max: Math.max(...group.map((item) => item.durationMs / 1000)) };
  });
  return { resourceMetrics: [{ resource: resource(), scopeMetrics: [{ scope: scope(), metrics: [
    { name: "veraxiv.control.requests", unit: "{request}", sum: { aggregationTemporality: 1, isMonotonic: true, dataPoints: sums.map((item) => ({ attributes: item.attributes, startTimeUnixNano: records[0]!.startedAtNs, timeUnixNano: records.at(-1)!.endedAtNs, asInt: item.count })) } },
    { name: "veraxiv.control.request.duration", unit: "s", histogram: { aggregationTemporality: 1, dataPoints: sums.map((item) => ({ attributes: item.attributes, startTimeUnixNano: records[0]!.startedAtNs, timeUnixNano: records.at(-1)!.endedAtNs, count: item.count, sum: item.sum, explicitBounds: item.explicitBounds, bucketCounts: item.bucketCounts, min: item.min, max: item.max })) } },
    { name: "veraxiv.control.failed_close", unit: "{request}", sum: { aggregationTemporality: 1, isMonotonic: true, dataPoints: [...groups.entries()].filter(([key]) => key.endsWith(":5")).map(([key, group]) => ({ attributes: [attr("http.route", key.slice(0, -2))], startTimeUnixNano: group[0]!.startedAtNs, timeUnixNano: group.at(-1)!.endedAtNs, asInt: String(group.length) })) } },
  ] }] }] };
}

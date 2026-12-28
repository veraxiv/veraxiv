import {parse, canonicalize} from "../../contracts/runtime/typescript/canonical";
import { decode, type ModelMap } from "../../contracts/generated/typescript/decode";
import type * as Models from "../../contracts/generated/typescript/models";

export type CredentialProvider = () => string | Promise<string>;
export interface RequestOptions {
  readonly signal?: AbortSignal;
}
/** Local task evidence is agent asserted, never independent work-item authority. */
export interface TaskReferenceInput {
  readonly task_id: string;
  readonly document: Readonly<Record<string, unknown>>;
}
export interface TaskReferenceResult {
  readonly evidence_id: string;
  readonly content_digest: string;
  readonly trust_class: "agent_asserted";
}
type CallOptions = { method: "GET" | "POST"; body?: unknown; requestSchema?: keyof ModelMap; signal?: AbortSignal; credential?: CredentialProvider; unwrapProposal?: boolean; secretBytes?: boolean };
export interface WaitOptions extends RequestOptions {
  /** Absolute Unix epoch deadline in milliseconds. */
  readonly deadlineMs: number;
}
export interface ClientOptions {
  readonly endpoint: string;
  readonly credential: CredentialProvider;
  readonly timeoutMs?: number;
  readonly maxReadAttempts?: number;
  readonly fetch?: typeof fetch;
  readonly random?: () => number;
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

export class VeraxivError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly requestId?: string,
    readonly status?: number,
    readonly retryable = false,
  ) {
    super(message);
    this.name = new.target.name;
  }
}
export class AuthenticationError extends VeraxivError {}
export class ApiError extends VeraxivError {}
export class ProtocolError extends VeraxivError {}
export class RequestValidationError extends VeraxivError {}
export class DeadlineExceededError extends VeraxivError {}
export class WaitAbortedError extends VeraxivError {}

export interface DecisionOutcome {
  readonly status: "PENDING" | "DECIDED";
  readonly decision?: Models.PolicyDecisionEnvelope;
  readonly state: Models.ActionState;
}

const MAX_BODY_BYTES = 1_048_576;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 120_000;
const MAX_READ_ATTEMPTS = 4;
const retryableReadStatuses = new Set([429, 503]);

async function readBounded(response: Response, limit = MAX_BODY_BYTES, sensitive = false): Promise<Uint8Array> {
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        if(sensitive){value.fill(0);void reader.cancel().catch(()=>undefined);}
        else await reader.cancel().catch(() => undefined);
        throw new ProtocolError(sensitive?"Secret response exceeded the 16 KiB limit":"Response exceeded the 1 MiB contract limit", "RESPONSE_TOO_LARGE", sensitive?undefined:response.headers.get("x-request-id") ?? undefined, response.status);
      }
      chunks.push(value);
    }
  } catch(error) {
    if(sensitive)for(const chunk of chunks)chunk.fill(0);
    throw error;
  } finally {
    reader.releaseLock();
  }
  const raw = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { raw.set(chunk, offset); offset += chunk.byteLength; if(sensitive)chunk.fill(0); }
  return raw;
}

function assertId(value: string, label: string): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)) {
    throw new TypeError(`${label} must be a valid Veraxiv identifier`);
  }
  return value;
}
function retryAfter(response: Response, now = Date.now()): number | undefined {
  const header = response.headers.get("retry-after");
  if (!header) return undefined;
  if (/^\d+(?:\.\d+)?$/.test(header.trim())) return Math.min(30_000, Number(header) * 1000);
  const parsed = Date.parse(header);
  return Number.isFinite(parsed) ? Math.max(0, Math.min(30_000, parsed - now)) : undefined;
}
function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new WaitAbortedError("Request was aborted", "ABORTED"));
    const timer = setTimeout(done, ms);
    function done() {
      signal?.removeEventListener("abort", abort);
      resolve();
    }
    function abort() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      reject(new WaitAbortedError("Request was aborted", "ABORTED"));
    }
    signal?.addEventListener("abort", abort, { once: true });
  });
}

export class VeraxivClient {
  readonly actions: ActionsClient;
  private readonly endpoint: URL;
  private readonly timeoutMs: number;
  private readonly maxReadAttempts: number;
  private readonly fetchImpl: typeof fetch;
  private readonly random: () => number;
  private readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;

  constructor(private readonly options: ClientOptions) {
    let endpoint: URL;
    try { endpoint = new URL(options.endpoint); } catch { throw new TypeError("endpoint must be an absolute URL"); }
    if (endpoint.protocol !== "https:" && !(endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname))) {
      throw new TypeError("endpoint must use HTTPS (HTTP is allowed only for loopback development)");
    }
    if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash) throw new TypeError("endpoint must not include credentials, query, or fragment");
    endpoint.pathname = endpoint.pathname.replace(/\/+$/, "");
    this.endpoint = endpoint;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    if (!Number.isInteger(this.timeoutMs) || this.timeoutMs < MIN_TIMEOUT_MS || this.timeoutMs > MAX_TIMEOUT_MS) throw new TypeError("timeoutMs must be between 100 and 120000");
    this.maxReadAttempts = options.maxReadAttempts ?? 3;
    if (!Number.isInteger(this.maxReadAttempts) || this.maxReadAttempts < 1 || this.maxReadAttempts > MAX_READ_ATTEMPTS) throw new TypeError("maxReadAttempts must be between 1 and 4");
    this.fetchImpl = options.fetch ?? globalThis.fetch;
    if (typeof this.fetchImpl !== "function") throw new TypeError("This runtime does not provide fetch; supply ClientOptions.fetch");
    this.random = options.random ?? Math.random;
    this.sleep = options.sleep ?? defaultSleep;
    this.actions = new ActionsClient(this);
  }

  async call<K extends keyof ModelMap>(schema: K, path: string, init: CallOptions): Promise<ModelMap[K]> {
    return this.transport(path, init, raw => decode(schema, raw));
  }

  /** Executes one purpose/version-bound managed read. The caller owns these
   * bytes and should clear them after use. Never automatically retry a lost
   * response: the native action may already be spent. No error body is decoded. */
  async readApplicationSecret(actionId:string,idempotencyKey:string,options:RequestOptions={}):Promise<Uint8Array>{
    assertId(actionId,"actionId");assertId(idempotencyKey,"idempotencyKey");
    return this.transport(`/v1/actions/${encodeURIComponent(actionId)}/read-secret`,{method:"POST",body:{schema_version:"1.0",idempotency_key:idempotencyKey},requestSchema:"execute-request",signal:options.signal,secretBytes:true},raw=>raw);
  }

  /** Uses the existing native local-task endpoint, with a fixed strict decoder.
   * No arbitrary response validator or alternate origin is exposed. */
  async registerTaskReference(actionId: string, input: TaskReferenceInput, options: RequestOptions = {}): Promise<TaskReferenceResult> {
    assertId(actionId, "actionId");
    const taskId = assertId(input?.task_id, "taskId");
    let document: ReturnType<typeof parse>;
    let digest: string;
    let evidenceId: string;
    try {
      if (!input || Object.keys(input).sort().join(",") !== "document,task_id"
          || !input.document || typeof input.document !== "object" || Array.isArray(input.document)) throw new Error();
      const bytes = new TextEncoder().encode(JSON.stringify(input.document));
      if (bytes.length > 32 * 1024) throw new Error();
      // Capture a validated JSON copy before awaiting: caller mutation cannot
      // change the sent document after the digest has been computed.
      document = parse(bytes);
      if (!document || typeof document !== "object" || Array.isArray(document)) throw new Error();
      const hash = async (value: unknown) => {
        const canonical = canonicalize(new TextEncoder().encode(JSON.stringify(value)));
        const result = await globalThis.crypto.subtle.digest("SHA-256", Uint8Array.from(canonical).buffer);
        return `sha256:${Array.from(new Uint8Array(result), byte => byte.toString(16).padStart(2, "0")).join("")}`;
      };
      digest = await hash(document);
      evidenceId = `task-ref-${(await hash({ action_id: actionId, task_id: taskId, digest })).slice(7)}`;
    } catch {
      throw new RequestValidationError("Invalid bounded task document", "REQUEST_SCHEMA_INVALID");
    }
    const body = { schema_version: "1.0", task_id: taskId, document };
    return this.transport(`/v1/actions/${encodeURIComponent(actionId)}/task-reference`,
      { method: "POST", body, signal: options.signal }, raw => {
        const value = parse(raw);
        if (!value || typeof value !== "object" || Array.isArray(value)
            || Object.keys(value).sort().join(",") !== "content_digest,evidence_id,trust_class"
            || value.content_digest !== digest || value.evidence_id !== evidenceId
            || value.trust_class !== "agent_asserted") throw new Error();
        return Object.freeze({ evidence_id: evidenceId, content_digest: digest, trust_class: "agent_asserted" as const });
      });
  }

  private async transport<T>(path: string, init: CallOptions, decodeResponse: (raw: Uint8Array) => T): Promise<T> {
    const isRead = init.method === "GET";
    let attempt = 0;
    while (true) {
      attempt++;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(new DOMException("Request timeout", "TimeoutError")), this.timeoutMs);
      const abort = () => controller.abort(init.signal?.reason);
      init.signal?.addEventListener("abort", abort, { once: true });
      try {
        if (init.signal?.aborted) throw new WaitAbortedError("Request was aborted", "ABORTED");
        const token = await (init.credential ?? this.options.credential)();
        if (typeof token !== "string" || token.trim().length === 0 || /[\r\n]/.test(token)) throw new AuthenticationError("Credential provider returned an invalid credential", "CREDENTIAL_INVALID");
        const headers = new Headers({ accept: init.secretBytes?"application/octet-stream":"application/json", authorization: `Bearer ${token}` });
        let body: string | undefined;
        if (init.body !== undefined) {
          headers.set("content-type", "application/json");
          body = JSON.stringify(init.body);
          if (init.requestSchema) {
            try { decode(init.requestSchema, new TextEncoder().encode(body)); }
            catch { throw new RequestValidationError("Request did not match the Veraxiv wire contract", "REQUEST_SCHEMA_INVALID"); }
          }
        }
        const response = await this.fetchImpl(new URL(path.replace(/^\//, ""), `${this.endpoint.toString().replace(/\/$/, "")}/`), {
          method: init.method,
          headers,
          body,
          signal: controller.signal,
          redirect: "error",
        });
        if (!response.ok) {
          if(init.secretBytes){void response.body?.cancel().catch(()=>undefined);throw new ApiError("Secret read refused; the action may already be spent","SECRET_READ_REFUSED",undefined,response.status,false);}
          if (isRead && attempt < this.maxReadAttempts && retryableReadStatuses.has(response.status)) {
            await response.body?.cancel().catch(() => undefined);
            const delay = retryAfter(response) ?? Math.min(2_000, 150 * 2 ** (attempt - 1)) * (0.75 + this.random() * 0.5);
            await this.sleep(delay, init.signal);
            continue;
          }
          throw await this.readApiError(response, token);
        }
        let secretLength:number|undefined;
        if(init.secretBytes){
          const length=response.headers.get("content-length")??"";
          if(response.headers.get("content-type")!=="application/octet-stream"||response.headers.get("cache-control")!=="no-store"||response.headers.has("content-encoding")||!/^([1-9][0-9]*)$/.test(length)||Number(length)>16384){void response.body?.cancel().catch(()=>undefined);throw new ProtocolError("Invalid secret response framing","SECRET_RESPONSE_INVALID");}
          secretLength=Number(length);
        }
        const raw = await readBounded(response,init.secretBytes?16384:MAX_BODY_BYTES,!!init.secretBytes);
        if(init.secretBytes&&raw.length!==secretLength){raw.fill(0);throw new ProtocolError("Incomplete secret response; the action may already be spent","SECRET_RESPONSE_INVALID");}
        try {
          if(init.unwrapProposal){
            const envelope=parse(raw);
            if(!envelope || Array.isArray(envelope) || typeof envelope!=="object" || Object.keys(envelope).sort().join(',')!=="proposal,schema_version" || envelope.schema_version!=="1.0")throw new Error();
            return decodeResponse(new TextEncoder().encode(JSON.stringify(envelope.proposal)));
          }
          return decodeResponse(raw);
        }
        catch { throw new ProtocolError("Response did not match the Veraxiv wire contract", "RESPONSE_SCHEMA_INVALID", response.headers.get("x-request-id") ?? undefined, response.status); }
      } catch (error) {
        if (error instanceof VeraxivError) throw error;
        if (controller.signal.aborted) {
          if (init.signal?.aborted) throw new WaitAbortedError("Request was aborted", "ABORTED");
          throw new VeraxivError(init.secretBytes?"Secret read timed out; the action may already be spent":"Request timed out; server-side work may still be running", "TRANSPORT_TIMEOUT", undefined, undefined, !init.secretBytes);
        }
        if (isRead && attempt < this.maxReadAttempts) {
          const delay = Math.min(2_000, 150 * 2 ** (attempt - 1)) * (0.75 + this.random() * 0.5);
          await this.sleep(delay, init.signal);
          continue;
        }
        throw new VeraxivError(init.secretBytes?"Secret read transport failed; the action may already be spent":"Transport failed; mutation outcome may be unknown", "TRANSPORT_ERROR", undefined, undefined, !init.secretBytes);
      } finally {
        clearTimeout(timeout);
        init.signal?.removeEventListener("abort", abort);
      }
    }
  }

  private async readApiError(response: Response, token: string): Promise<ApiError> {
    const requestId = response.headers.get("x-request-id") ?? undefined;
    let raw: Uint8Array;
    try { raw = await readBounded(response); }
    catch (error) {
      if (error instanceof ProtocolError) return new ApiError("Veraxiv API request failed", "API_ERROR", requestId, response.status, retryableReadStatuses.has(response.status));
      return new ApiError("Veraxiv API request failed", "API_ERROR", requestId, response.status, retryableReadStatuses.has(response.status));
    }
    try {
      const parsed = decode("error", raw);
      const message = token ? parsed.error.message.split(token).join("[REDACTED]") : parsed.error.message;
      return new ApiError(message, parsed.error.code, parsed.error.request_id || requestId, response.status, parsed.error.retryable);
    } catch {
      return new ApiError("Veraxiv API returned an invalid error response", "API_ERROR_INVALID", requestId, response.status, retryableReadStatuses.has(response.status));
    }
  }

  async waitForDecision(actionId: string, options: WaitOptions): Promise<DecisionOutcome> {
    assertDeadline(options.deadlineMs);
    let pause = 100;
    while (Date.now() < options.deadlineMs) {
      if (options.signal?.aborted) throw new WaitAbortedError("Wait was aborted; action state was not cancelled", "ABORTED");
      const decision = await this.actions.getDecision(actionId, options);
      if (decision.status === "DECIDED") return decision;
      await this.sleep(Math.min(pause, options.deadlineMs - Date.now()), options.signal);
      pause = Math.min(2_000, Math.ceil(pause * 1.7));
    }
    throw new DeadlineExceededError("Decision wait deadline elapsed; action may still be pending", "DEADLINE_EXCEEDED");
  }

  async waitForApproval(actionId: string, options: WaitOptions): Promise<Models.ActionState> {
    assertDeadline(options.deadlineMs);
    let pause = 100;
    while (Date.now() < options.deadlineMs) {
      if (options.signal?.aborted) throw new WaitAbortedError("Approval observation was aborted; approval state was not changed", "ABORTED");
      const state = await this.actions.get(actionId, options);
      if (state.authorization !== "EVALUATING" && !(state.authorization === "REQUIRE_APPROVAL" && state.approval_status === "WAITING_APPROVAL")) {
        return state;
      }
      await this.sleep(Math.min(pause, options.deadlineMs - Date.now()), options.signal);
      pause = Math.min(2_000, Math.ceil(pause * 1.7));
    }
    throw new DeadlineExceededError("Approval observation deadline elapsed; approval and action state may still be pending", "DEADLINE_EXCEEDED");
  }

  async waitForOutcome(actionId: string, options: WaitOptions): Promise<Models.ActionState> {
    assertDeadline(options.deadlineMs);
    let pause = 100;
    while (Date.now() < options.deadlineMs) {
      if (options.signal?.aborted) throw new WaitAbortedError("Wait was aborted; target execution was not cancelled", "ABORTED");
      const state = await this.actions.get(actionId, options);
      if (["EXECUTED", "EXECUTION_FAILED", "OUTCOME_UNKNOWN"].includes(state.execution) && ["VERIFIED", "DRIFT_DETECTED", "RECONCILIATION_FAILED", "INDETERMINATE"].includes(state.reconciliation)) return state;
      await this.sleep(Math.min(pause, options.deadlineMs - Date.now()), options.signal);
      pause = Math.min(2_000, Math.ceil(pause * 1.7));
    }
    throw new DeadlineExceededError("Execution observation deadline elapsed; target work may still be running", "DEADLINE_EXCEEDED");
  }
}

function assertDeadline(value: number): void {
  if (!Number.isSafeInteger(value) || value <= Date.now()) throw new TypeError("deadlineMs must be an absolute future Unix epoch timestamp");
}

export class ActionsClient {
  constructor(private readonly client: VeraxivClient) {}

  readSecret(actionId:string,idempotencyKey:string,options:RequestOptions={}){return this.client.readApplicationSecret(actionId,idempotencyKey,options);}

  async normalizeApplicationSecret(input:Models.ApplicationSecretNormalizationRequest,options:RequestOptions={}){
    let snapshot:Models.ApplicationSecretNormalizationRequest;
    try{snapshot=decode("application-secret-normalization-request",new TextEncoder().encode(JSON.stringify(input)));}
    catch{throw new RequestValidationError("Invalid bounded application secret normalization input","REQUEST_SCHEMA_INVALID");}
    const proposal=await this.client.call("action-proposal","/v1/actions/normalize/native-application-secret-read",{method:"POST",body:snapshot,requestSchema:"application-secret-normalization-request",signal:options.signal,unwrapProposal:true});
    const parameters=proposal.parameters as {purpose?:string},resource=proposal.resource as {secret_id?:string};
    const canonical=(value:unknown)=>new TextDecoder().decode(canonicalize(new TextEncoder().encode(JSON.stringify(value))));
    if(proposal.action_type!=="secret.read"||proposal.normalizer_id!=="native-application-secret-read"||proposal.normalizer_version!=="1.0"||proposal.idempotency_key!==snapshot.idempotency_key||parameters.purpose!==snapshot.native_request.purpose||resource.secret_id!==snapshot.native_request.secret_id
        || ["delegation_chain","task_refs","artifact_refs","context_refs"].some(key=>canonical((proposal as unknown as Record<string,unknown>)[key])!==canonical((snapshot as unknown as Record<string,unknown>)[key])))throw new ProtocolError("Normalization response changed request bindings","NORMALIZATION_BINDING_MISMATCH");
    return proposal;
  }

  /** Attaches only a digest-bound agent-asserted local task document. Native
   * admission controls configured collector, tenant, principal and action. */
  registerTaskReference(actionId: string, input: TaskReferenceInput, options: RequestOptions = {}) {
    return this.client.registerTaskReference(actionId, input, options);
  }

  /** Stages exact SQL at the managed adapter. It grants no execution authority. */
  async normalizePostgres(input:{idempotency_key:string;native_request:{sql:string};delegation_chain:readonly {id:string;digest:string}[];task_refs:readonly {id:string;digest:string}[];artifact_refs:readonly {id:string;digest:string}[];context_refs:readonly {id:string;digest:string}[]},options:RequestOptions={}) {
    type Input=typeof input;
    const validate=(input:Input)=>{
    const keys=Object.keys(input??{}).sort().join(',');
    if(keys!=="artifact_refs,context_refs,delegation_chain,idempotency_key,native_request,task_refs" || Object.keys(input.native_request??{}).join(',')!=="sql" || typeof input.native_request.sql!=="string" || !input.native_request.sql || new TextEncoder().encode(input.native_request.sql).length>16_384)throw new RequestValidationError("Invalid PostgreSQL normalization input","REQUEST_SCHEMA_INVALID");
    assertId(input.idempotency_key,"idempotencyKey");
    for(const refs of [input.delegation_chain,input.task_refs,input.artifact_refs,input.context_refs]){
      if(!Array.isArray(refs)||refs.length>1024)throw new RequestValidationError("Invalid references","REQUEST_SCHEMA_INVALID");
      for(const ref of refs){if(!ref||Object.keys(ref).sort().join(',')!=="digest,id"||typeof ref.digest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(ref.digest))throw new RequestValidationError("Invalid reference","REQUEST_SCHEMA_INVALID");assertId(ref.id,"referenceId");}
    }
    };
    validate(input);
    // Own the complete input before any asynchronous credential/transport work.
    // Revalidate the snapshot so getters/toJSON cannot change its closed shape.
    try {
      const raw=new TextEncoder().encode(JSON.stringify(input));
      if(raw.length>1_048_576)throw new Error();
      input=parse(raw) as unknown as Input;
    }catch{throw new RequestValidationError('Invalid bounded PostgreSQL normalization input','REQUEST_SCHEMA_INVALID');}
    validate(input);
    const proposal=await this.client.call("action-proposal","/v1/actions/normalize/postgres-destructive-sql",{method:"POST",body:input,requestSchema:"postgres-normalization-request",signal:options.signal,unwrapProposal:true});
    const sqlHash=await globalThis.crypto.subtle.digest("SHA-256",new TextEncoder().encode(input.native_request.sql));
    const requestDigest=`sha256:${Array.from(new Uint8Array(sqlHash),byte=>byte.toString(16).padStart(2,"0")).join("")}`;
    const canonical=(value:unknown)=>new TextDecoder().decode(canonicalize(new TextEncoder().encode(JSON.stringify(value))));
    if(!['database.write','database.delete'].includes(proposal.action_type) || proposal.normalizer_id!=="postgres-destructive-sql" || proposal.normalizer_version!=="1.0" || proposal.idempotency_key!==input.idempotency_key || (proposal.parameters as {request_digest?:string}).request_digest!==requestDigest
      || ["delegation_chain","task_refs","artifact_refs","context_refs"].some(key=>canonical((proposal as unknown as Record<string,unknown>)[key])!==canonical((input as unknown as Record<string,unknown>)[key])))throw new ProtocolError("Normalization response changed request bindings","NORMALIZATION_BINDING_MISMATCH");
    return proposal;
  }
  async propose(intent: Models.ActionProposal, options: RequestOptions = {}): Promise<ActionHandle> {
    const result = await this.client.call("operation-response", "/v1/actions", { method: "POST", body: intent, requestSchema: "action-proposal", signal: options.signal });
    return new ActionHandle(this.client, result.action_id);
  }
  async get(actionId: string, options: RequestOptions = {}): Promise<Models.ActionState> {
    return this.client.call("action-state", `/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}`, { method: "GET", signal: options.signal });
  }
  async getDecision(actionId: string, options: RequestOptions = {}): Promise<DecisionOutcome> {
    const response = await this.client.call("decision-response", `/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}/decision`, { method: "GET", signal: options.signal });
    return response.status === "DECIDED" ? { status: response.status, decision: response.decision, state: response.state } : { status: response.status, state: response.state };
  }
  waitForApproval(actionId: string, options: WaitOptions): Promise<Models.ActionState> {
    return this.client.waitForApproval(actionId, options);
  }
  async authorize(actionId: string, idempotencyKey: string, options: RequestOptions = {}): Promise<Models.OperationResponse> {
    assertId(idempotencyKey, "idempotencyKey");
    const body: Models.EvaluateRequest = { schema_version: "1.0", idempotency_key: idempotencyKey };
    return this.client.call("operation-response", `/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}/evaluate`, { method: "POST", body, requestSchema: "evaluate-request", signal: options.signal });
  }
  async approve(actionId: string, disposition: "APPROVED" | "DENIED", idempotencyKey: string, humanToken: string, options: RequestOptions = {}): Promise<Models.OperationResponse> {
    assertId(idempotencyKey, "idempotencyKey");
    if (typeof humanToken !== "string" || !/^[A-Za-z0-9._~-]{1,16384}$/.test(humanToken)) {
      throw new AuthenticationError("A dedicated human credential is required", "CREDENTIAL_INVALID");
    }
    const body: Models.ApprovalRequest = { schema_version: "1.0", disposition, idempotency_key: idempotencyKey };
    const result = await this.client.call("operation-response", `/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}/approvals`, {
      method: "POST", body, requestSchema: "approval-request", signal: options.signal,
      credential: () => humanToken,
    });
    if(result.action_id!==actionId||result.state.action_id!==actionId)throw new ProtocolError("Approval response did not match requested action","RESPONSE_BINDING_INVALID");
    return result;
  }
  async executeManaged(actionId: string, idempotencyKey: string, options: RequestOptions = {}): Promise<ExecutionHandle> {
    assertId(idempotencyKey, "idempotencyKey");
    const body: Models.ExecuteRequest = { schema_version: "1.0", idempotency_key: idempotencyKey };
    const result = await this.client.call("operation-response", `/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}/execute`, { method: "POST", body, requestSchema: "execute-request", signal: options.signal });
    return new ExecutionHandle(this.client, result.action_id, result.operation_id);
  }
  async recordExecution(actionId: string, external: Omit<Models.ExternalExecutionRequest, "schema_version" | "assurance">, options: RequestOptions = {}): Promise<void> {
    assertId(external.idempotency_key, "idempotencyKey");
    const body: Models.ExternalExecutionRequest = { ...external, assurance: "SDK_GATED", schema_version: "1.0" };
    await this.client.call("operation-response", `/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}/execution`, { method: "POST", body, requestSchema: "external-execution-request", signal: options.signal });
  }
  async getReceipt(actionId: string, options: RequestOptions = {}): Promise<Models.ReceiptResponse> {
    return this.client.call("receipt-response", `/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}/receipt`, { method: "GET", signal: options.signal });
  }
  async getEvents(actionId: string, options: RequestOptions & { cursor?: string; limit?: number } = {}): Promise<Models.EventsResponse> {
    const url = new URL(`/v1/actions/${encodeURIComponent(assertId(actionId, "actionId"))}/events`, "https://veraxiv.invalid");
    if (options.cursor !== undefined) url.searchParams.set("cursor", assertId(options.cursor, "cursor"));
    if (options.limit !== undefined) {
      if (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 100) throw new TypeError("limit must be between 1 and 100");
      url.searchParams.set("limit", String(options.limit));
    }
    return this.client.call("events-response", `${url.pathname}${url.search}`, { method: "GET", signal: options.signal });
  }
  /** Traverse the current cursor history; this is not a live subscription or authority proof. */
  async *iterateEvents(actionId: string, options: RequestOptions & { cursor?: string; limit?: number; maxPages?: number } = {}): AsyncGenerator<Models.Event> {
    const id = assertId(actionId, "actionId");
    let cursor = options.cursor === undefined ? undefined : assertId(options.cursor, "cursor");
    const limit = options.limit ?? 100;
    const maxPages = options.maxPages ?? 100;
    const signal = options.signal;
    if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !Number.isInteger(maxPages) || maxPages < 1 || maxPages > 100) throw new TypeError("event page size and budget must be between 1 and 100");
    const cursors = new Set<string>(cursor === undefined ? [] : [cursor]);
    const events = new Set<string>();
    let tenant: string | undefined;
    const abort = () => { if (signal?.aborted) throw new WaitAbortedError("Event traversal aborted", "WAIT_ABORTED"); };
    for (let pageNumber = 0; pageNumber < maxPages; pageNumber++) {
      abort();
      const page = await this.getEvents(id, { ...(cursor === undefined ? {} : {cursor}), limit, ...(signal ? {signal} : {}) });
      abort();
      const ids = new Set<string>();
      let pageTenant = tenant;
      for (const event of page.events) {
        pageTenant ??= event.tenant_id;
        if (event.action_id !== id || event.tenant_id !== pageTenant || events.has(event.event_id) || ids.has(event.event_id)) throw new ProtocolError("Event page changed traversal bindings", "EVENT_PAGE_INVALID");
        ids.add(event.event_id);
      }
      if (page.events.length > limit || (page.next_cursor !== undefined && (!page.events.length || cursors.has(page.next_cursor)))) throw new ProtocolError("Event continuation did not advance", "EVENT_PAGE_INVALID");
      tenant = pageTenant;
      for (const eventId of ids) events.add(eventId);
      if (page.next_cursor !== undefined) cursors.add(page.next_cursor);
      for (const event of page.events) { abort(); yield event; }
      abort();
      if (page.next_cursor === undefined) return;
      cursor = page.next_cursor;
    }
    throw new ProtocolError("Event page budget exhausted with continuation remaining", "EVENT_PAGE_LIMIT");
  }
  async verifyReceipt(bundle: Models.ReceiptBundle, options: RequestOptions = {}): Promise<Models.VerificationResult> {
    return this.client.call("verification-result", "/v1/receipts/verify", { method: "POST", body: bundle, requestSchema: "receipt-bundle", signal: options.signal });
  }
}

export class ActionHandle {
  constructor(private readonly client: VeraxivClient, readonly id: string) {}
  get(options: RequestOptions = {}) { return this.client.actions.get(this.id, options); }
  authorize(idempotencyKey: string, options: RequestOptions = {}) { return this.client.actions.authorize(this.id, idempotencyKey, options); }
  approve(disposition: "APPROVED" | "DENIED", idempotencyKey: string, humanToken: string, options: RequestOptions = {}) { return this.client.actions.approve(this.id, disposition, idempotencyKey, humanToken, options); }
  getDecision(options: RequestOptions = {}) { return this.client.actions.getDecision(this.id, options); }
  waitForDecision(options: WaitOptions) { return this.client.waitForDecision(this.id, options); }
  waitForApproval(options: WaitOptions) { return this.client.waitForApproval(this.id, options); }
  executeManaged(idempotencyKey: string, options: RequestOptions = {}) { return this.client.actions.executeManaged(this.id, idempotencyKey, options); }
  recordExecution(external: Omit<Models.ExternalExecutionRequest, "schema_version" | "assurance">, options: RequestOptions = {}) { return this.client.actions.recordExecution(this.id, external, options); }
  getReceipt(options: RequestOptions = {}) { return this.client.actions.getReceipt(this.id, options); }
  getEvents(options: RequestOptions & { cursor?: string; limit?: number } = {}) { return this.client.actions.getEvents(this.id, options); }
}

export class ExecutionHandle {
  constructor(private readonly client: VeraxivClient, readonly actionId: string, readonly id: string) {}
  waitForOutcome(options: WaitOptions) { return this.client.waitForOutcome(this.actionId, options); }
}

export type { Models };

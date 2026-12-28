import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import type { IncomingMessage } from 'node:http';
import { queryGateway } from './identity-transport.js';
import { ActionProposalError } from './action-proposals.js';
import { canonicalJson } from './decision-inventory.js';
function checked(validator: string, schema: string, raw: Buffer, request = false): Record<string, unknown> {
    const result = spawnSync(validator, [schema], { input: raw, timeout: 5000, maxBuffer: 1048576 });
    if (result.error || result.status === null)
        throw new ActionProposalError('NORMALIZER_UNAVAILABLE', 503);
    if (result.status !== 0)
        throw new ActionProposalError(request ? 'INVALID_NORMALIZATION_REQUEST' : 'NORMALIZER_BAD_RESPONSE', request ? 400 : 503);
    try {
        return JSON.parse(result.stdout.toString('utf8'));
    }
    catch {
        throw new ActionProposalError('NORMALIZER_BAD_RESPONSE', 503);
    }
}
/** Strict raw native parsing rejects duplicate keys before JavaScript can collapse
 * them. It does not establish identity or execution permission. */
export function applicationSecretNormalizationInput(raw: Buffer, validator: string) {
    if (raw.length > 32768)
        throw new ActionProposalError('BODY_TOO_LARGE', 413);
    return checked(validator, 'application-secret-normalization-request', raw, true);
}
export async function normalizeApplicationSecret(request: IncomingMessage, socket: string | undefined, validator: string) {
    if (!socket)
        throw new ActionProposalError('NORMALIZER_UNAVAILABLE', 503);
    const authorizations: string[] = [];
    for (let i = 0; i < request.rawHeaders.length; i += 2)
        if (request.rawHeaders[i]?.toLowerCase() === 'authorization')
            authorizations.push(request.rawHeaders[i + 1] ?? '');
    if (authorizations.length !== 1 || !/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorizations[0]!))
        throw new ActionProposalError('AUTHENTICATION_FAILED', 401);
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
        const bytes = Buffer.from(chunk);
        size += bytes.length;
        if (size > 32768)
            throw new ActionProposalError('BODY_TOO_LARGE', 413);
        chunks.push(bytes);
    }
    const input = applicationSecretNormalizationInput(Buffer.concat(chunks), validator), actionId = randomUUID();
    const body = JSON.stringify({ ...input, action_id: actionId });
    const frame = Buffer.from(`POST /v1/actions/normalize/native-application-secret-read HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: ${authorizations[0]}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
    const response = await queryGateway(socket, frame, 30).catch(() => { throw new ActionProposalError('NORMALIZER_UNAVAILABLE', 503); });
    const boundary = response.indexOf('\r\n\r\n');
    if (boundary < 0)
        throw new ActionProposalError('NORMALIZER_BAD_RESPONSE', 503);
    const headers = response.subarray(0, boundary).toString('latin1').split('\r\n');
    const status = Number(/^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/.exec(headers[0] ?? '')?.[1]);
    if (status !== 200)
        throw new ActionProposalError('NORMALIZATION_REFUSED', [400, 401, 403].includes(status) ? status : 503);
    const lengths = headers.filter(line => /^content-length:/i.test(line)), payload = response.subarray(boundary + 4);
    if (lengths.length !== 1 || !/^content-length:\s*(0|[1-9][0-9]*)\s*$/i.test(lengths[0]!) || Number(lengths[0]!.split(':')[1]) !== payload.length || headers.some(line => /^transfer-encoding:/i.test(line)))
        throw new ActionProposalError('NORMALIZER_BAD_RESPONSE', 503);
    const result = checked(validator, 'application-secret-normalization-result', payload), intent = result.action_intent as Record<string, unknown>;
    const native=input.native_request as Record<string,unknown>, parameters=intent.parameters as Record<string,unknown>, resource=intent.resource as Record<string,unknown>;
    if(intent.action_id!==actionId || intent.normalizer_id!=='native-application-secret-read' || intent.normalizer_version!=='1.0' || intent.action_type!=='secret.read' || intent.idempotency_key!==input.idempotency_key
        || resource.secret_id!==native.secret_id || parameters.purpose!==native.purpose || parameters.recipient_principal_id!==intent.principal_id)
        throw new ActionProposalError('NORMALIZER_BAD_RESPONSE',503);
    for (const field of ['delegation_chain', 'task_refs', 'artifact_refs', 'context_refs'])
        if (canonicalJson(intent[field]) !== canonicalJson(input[field]))
            throw new ActionProposalError('NORMALIZER_BAD_RESPONSE', 503);
    const proposal: Record<string, unknown> = { schema_version: '1.0' };
    for (const field of ['action_type', 'resource', 'parameters', 'normalizer_id', 'normalizer_version', 'idempotency_key', 'delegation_chain', 'task_refs', 'artifact_refs', 'context_refs'])
        proposal[field] = intent[field];
    checked(validator, 'action-proposal', Buffer.from(JSON.stringify(proposal)));
    const responseBody = { schema_version: '1.0', proposal };
    checked(validator, 'action-normalization-response', Buffer.from(JSON.stringify(responseBody)));
    return { status: 200 as const, body: responseBody };
}

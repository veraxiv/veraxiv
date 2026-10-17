#!/usr/bin/env node
const { execFile } = require('node:child_process');
const { readFile } = require('node:fs/promises');
const { VeraxivClient } = require('../dist/sdk-typescript/src/index.js');

function fail(message) {
  process.stderr.write(`${JSON.stringify({ error: message })}\n`);
  process.exitCode = 1;
}

async function main(args, env = process.env) {
  const [domain, operation, ...rest] = args;
  if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) {
    process.stdout.write('veraxiv action {propose <file>|get <id>|decision <id>|approve <id> <approve|deny> <idempotency-key>|execute <id> <idempotency-key>|receipt <id>} | veraxiv receipt verify <bundle.json> <trust-config.json>\n');
    return;
  }
  if (domain === 'receipt' && operation === 'verify' && rest.length === 2) {
    const verifier = env.VERAXIV_RECEIPT_VERIFIER;
    if (!verifier) throw new Error('VERAXIV_RECEIPT_VERIFIER must point to the offline Rust verifier binary');
    const result = await new Promise((resolve, reject) => {
      execFile(verifier, [rest[1], rest[0]], { timeout: 30_000, maxBuffer: 1_048_576, windowsHide: true }, (error, stdout) => {
        if (error && ![1, 2].includes(error.code)) return reject(new Error('offline verifier could not be started'));
        resolve({ stdout, code: error?.code || 0 });
      });
    });
    process.stdout.write(`${result.stdout.trim()}\n`);
    process.exitCode = result.code;
    return;
  }

  const endpoint = env.VERAXIV_URL;
  const humanApproval = domain === 'action' && operation === 'approve';
  const token = humanApproval ? env.VERAXIV_HUMAN_TOKEN : env.VERAXIV_TOKEN;
  if (!endpoint || !token) throw new Error(humanApproval
    ? 'Set VERAXIV_URL and VERAXIV_HUMAN_TOKEN; dedicated human tokens are read only from the environment'
    : 'Set VERAXIV_URL and VERAXIV_TOKEN; tokens are read only from the environment');
  const workloadToken = env.VERAXIV_TOKEN;
  const client = new VeraxivClient({ endpoint, credential: () => workloadToken || token });
  if (domain === 'action' && operation === 'propose' && rest.length === 1) {
    const raw = await readFile(rest[0]);
    if (raw.byteLength > 1_048_576) throw new Error('proposal file exceeds 1 MiB');
    const proposal = JSON.parse(raw.toString('utf8'));
    const handle = await client.actions.propose(proposal);
    process.stdout.write(`${JSON.stringify({ action_id: handle.id })}\n`);
    return;
  }
  if (domain === 'action' && operation === 'get' && rest.length === 1) {
    process.stdout.write(`${JSON.stringify(await client.actions.get(rest[0]))}\n`);
    return;
  }
  if (domain === 'action' && operation === 'decision' && rest.length === 1) {
    process.stdout.write(`${JSON.stringify(await client.actions.getDecision(rest[0]))}\n`);
    return;
  }
  if (humanApproval && rest.length === 3 && ['approve', 'deny'].includes(rest[1])) {
    const result = await client.actions.approve(rest[0], rest[1] === 'approve' ? 'APPROVED' : 'DENIED', rest[2], token);
    process.stdout.write(`${JSON.stringify({ action_id: result.action_id, operation_id: result.operation_id, authorization: result.state.authorization, approval_status: result.state.approval_status })}\n`);
    return;
  }
  if (domain === 'action' && operation === 'execute' && rest.length === 2) {
    const result = await client.actions.executeManaged(rest[0], rest[1]);
    process.stdout.write(`${JSON.stringify({ action_id: result.actionId, operation_id: result.id })}\n`);
    return;
  }
  if (domain === 'action' && operation === 'receipt' && rest.length === 1) {
    process.stdout.write(`${JSON.stringify(await client.actions.getReceipt(rest[0]))}\n`);
    return;
  }
  throw new Error('usage: veraxiv action {propose <file>|get <id>|decision <id>|approve <id> <approve|deny> <idempotency-key>|execute <id> <idempotency-key>|receipt <id>} | veraxiv receipt verify <bundle.json> <trust-config.json>');
}

if (require.main === module) main(process.argv.slice(2)).catch((error) => fail(error?.message || 'command failed'));
module.exports = { main };

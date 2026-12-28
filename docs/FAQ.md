# Frequently asked questions

## What is Veraxiv?

Veraxiv is an authority boundary between an AI agent and a consequential action. It binds identity, delegation, policy, required human approval, managed execution, observed state, and verifiable evidence to one exact action.

## Does this release include hosted or Enterprise Veraxiv?

No. This source snapshot provides the self-hosted Open Core development release for one operator. Hosted and Enterprise are not currently generally available, production-supported Veraxiv releases. This statement is about release availability; source modules or roadmap material do not establish a supported product offering. See [Editions and deployment options](DEPLOYMENT-OPTIONS.md) for what is included and the current limits.

## Is Veraxiv the agent or decision-maker?

No. The agent proposes an action. Veraxiv's trusted identity, delegation, and deterministic policy path decides whether that exact action is eligible to proceed. A model may return a bounded signal when explicitly configured, but it does not grant authority.

## Does the default installation require Jev or another model?

No. `init` leaves model providers unconfigured. The local PostgreSQL workflow uses deterministic policy and can run without a model. The optional source profiles include Jev `jev-1.13.0` for bounded decision signals and `ollama/qwen3:0.6b` for local action-status summaries. They are not started by the normal launcher. A model-required policy must fail closed if its required signal is missing or unavailable; disabling a model cannot turn that policy into ALLOW. See [Model profiles and authority](runbooks/model-profiles.md).

## What does a model do when one is configured?

A model can contribute only the bounded input defined by its contract, such as a classification signal or an explanation. Veraxiv validates that input and evaluates it with policy. A model cannot set tenant identity, edit grants, approve an action, issue a final decision, execute SQL, or set reconciliation state.

## Does the console let me configure every capability?

The current console is an authenticated, read-only view of session, action, policy, approval, and evidence records. It does not provide a general policy editor, membership console, provider setup wizard, or deployment manager. Some service-level configuration and product journeys are represented by source modules and task scenarios; source presence does not mean the browser has an operator workflow for it.

## What can the included managed adapter change?

The packaged managed target is a disposable PostgreSQL database with a narrow, normalized SQL operation. It is intentionally not arbitrary shell access, arbitrary SQL, or a connection manager for an existing application database. The sample workflow deletes one row selected by an exact tenant-bound predicate and verifies the rows left behind.

## Does an ALLOW result execute the action immediately?

No. Execution checks current authorization, the exact action digest, target preconditions, required approval, current grant state, and a one-use admission at the managed boundary. The adapter receives only the action it is configured to run.

## Does an approval mean the action is allowed?

No. Approval is evidence that an authorized human approved one exact action and decision context. Veraxiv reevaluates current authority after approval. A denial, stale approval, changed action, revoked grant, or missing proof does not authorize execution.

## What does reconciliation prove?

Reconciliation compares a fresh observation of the target with the expected state. `VERIFIED` means that comparison matched under the configured checks. It does not prove the policy was wise, the action was beneficial, or the target stayed unchanged afterward.

## What does a signed receipt prove?

A verifier can establish that the signed content matches a trusted key and that the receipt's action, decision, and observation bindings validate under its verification policy. A valid signature alone does not prove the action was safe or that the signer should have been trusted. Keep trust roots independently of the data being verified.

## Where are installation credentials stored?

The launcher stores local passwords, signing configuration, generated Compose settings, and the identity certificate under the absolute state directory passed to `init`. That path must be private, owned by the current non-root operator, outside the source checkout, and protected from other local users. The `info` command prints the location without revealing the values.

## Why does the browser warn about identity.localhost?

The local identity endpoint uses a self-signed development certificate. Some browsers require local trust for that certificate. Trust only the generated certificate in the local development environment if needed; never disable TLS verification globally or share the private key.

## Do SDKs authorize an action?

No. SDKs validate request and response shapes, carry the credential supplied by the application, and expose API methods. The server and native enforcement boundary own authorization. If an agent can call the target directly, it can bypass an SDK; protect the target path so consequential writes go through the managed adapter.

## Are all SDKs published packages?

No. TypeScript, Python, Go, and Rust clients are included as source development packages. Follow the README in the relevant package. Their methods and release status differ; do not assume the same production-ready package installation across languages.

## What does the MCP server expose?

The local PostgreSQL profile provides bounded proposal, task-reference, action lookup, evaluation, execution request, and receipt lookup tools. The MCP process does not hold the PostgreSQL credential or run SQL. Human review and execution authority remain in Veraxiv. Use a compatible local host setup and a distinct original workload proof source.

## Is MCP enabled in a normal installation?

No. Use `init --agent-hosts` before building if you need the optional host profile. It requires Docker host-network support. See the [MCP setup guide](tutorials/coding-agent-local.md) for the limits and setup sequence.

## Can I let an agent read an application secret?

The source includes a purpose-bound application-data read path and SDK methods, but the default installation disables it and does not provide the required operator source-provisioning flow. Do not use it with valuable data based only on the SDK methods being present. See the [feature status and boundary](runbooks/application-secret-read.md).

## What if policy, identity, approval, or the target is unavailable?

A required dependency failure is not ALLOW. An uncertain execution or observation remains unknown until the target is read again. Do not retry a destructive action with a new idempotency key until you have checked the recorded action and target state.

## Does the starter create an ALLOW policy?

No. Initialization creates local identities, keys, and service configuration; it does not install a permissive policy or authorize an agent. The sample task scenario provisions its own disposable policy and target for that run.

## What should I run to see the full local scenario?

From the repository root, `node tests/product/local-postgres-workflow.mjs` starts an isolated disposable installation, exercises the scoped scenario, then removes that scenario's own containers, volumes, network, and temporary state. It is a task-scoped acceptance example, not a routine persistent-data command.

## Can I use this snapshot for important production data?

The included target is explicitly disposable, the browser console is read-only, and installation backup/restore and upgrade migrations are not qualified as a complete operator lifecycle. Treat this as a development snapshot. Review [Capabilities and qualification](CAPABILITIES.md) and the [security guide](05-security-and-conformance.md) before evaluating another path.

## How do I stop without deleting my data?

Run `node tools/distribution/veraxiv.mjs down --state /absolute/private/state`. It stops the Compose project and preserves volumes and credentials. `up` resumes the built images. Permanent volume deletion is a separate, irreversible operator action; see [Install and operate](../INSTALL.md).

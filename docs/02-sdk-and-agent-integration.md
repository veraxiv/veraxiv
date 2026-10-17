# SDK usage and agent integration

Veraxiv SDKs are clients of the control API. They validate request and response contracts, carry a caller-provided credential, and expose action, approval, execution, event, and receipt operations. They do not make authorization decisions. The server derives tenant and principal authority from authenticated identity state.

## Included clients

The source distribution contains TypeScript, Python, Go, and Rust clients under `packages/sdk-*`. These are unpublished development packages. Build or install them from the local source directories using each package's README; there is no registry install command in this repository.

The clients provide strict wire-contract checks, bounded reads, and deadline-aware waits. Mutation failures are not blindly replayed because the server or target may already have processed the request. Full feature parity across all four clients is still in progress; consult the package-specific documentation for available methods.

## Credential and identity rules

- Supply an original short-lived workload credential through the client's credential callback. Do not put it in an action body, task reference, log, or source file.
- The workload host obtains the credential from its trusted runtime. An agent-provided `principal_id`, tenant, or model assertion does not establish identity.
- Human approval uses a separate, fresh human credential. Keep that call inside a human-authenticated application or use the local console flow.
- Use HTTPS for non-loopback endpoints. HTTP is accepted by clients only for local loopback development.
- An SDK embedded in agent-controlled code cannot prevent that agent from bypassing the SDK if it also has direct access to the target.

## Local PostgreSQL example

The TypeScript SDK contains a normalizer for the disposable PostgreSQL target used by the local managed-execution walkthrough. Normalization creates a proposal; it does not grant permission or execute SQL.

```typescript
import { VeraxivClient } from "@veraxiv/sdk";

const client = new VeraxivClient({
  endpoint: "http://127.0.0.1:8080",
  credential: () => readOriginalWorkloadAssertion(),
});

const proposal = await client.actions.normalizePostgres({
  idempotency_key: "normalize:task-42",
  native_request: {
    sql: "DELETE FROM app.sessions WHERE tenant_id = 'tenant-local' AND id = 1",
  },
  delegation_chain: await readConfiguredGrantReferences(),
  task_refs: await readExactTaskReferences(),
  artifact_refs: [],
  context_refs: [],
});

const action = await client.actions.propose(proposal);
await action.authorize("evaluate:task-42");
const decision = await action.waitForDecision({ deadlineMs: Date.now() + 30_000 });

if (decision.status !== "DECIDED" || decision.decision?.outcome !== "ALLOW") {
  throw new Error("Veraxiv did not authorize this action");
}

const execution = await action.executeManaged("execute:task-42");
const state = await execution.waitForOutcome({ deadlineMs: Date.now() + 120_000 });
const receipt = await action.getReceipt();
```

The three `read...` functions represent workload-runtime inputs and are not SDK methods. Replace the example identifiers with unique idempotency keys. When policy requires approval, stop after the decision becomes `REQUIRE_APPROVAL`; a human must review the exact action in the console and complete the configured MFA flow before a later evaluation can allow execution. See the [local managed database walkthrough](tutorials/local-managed-database.md) for the runnable setup, exact SQL, expected row state, and cleanup behavior.

## SDK-gated execution

The clients also expose `recordExecution` for applications that perform their own side effect. This is reported with the explicit `SDK_GATED` assurance level. The application can bypass its own SDK checks, and the report is not managed execution or independent reconciliation. Use the local managed adapter when the action needs an enforced execution boundary.

## MCP clients

The local MCP client exposes the configured Veraxiv operations to an agent host. Follow `integrations/mcp/README.md` and [the managed database walkthrough](tutorials/local-managed-database.md). The host must preserve the original workload identity and protect its local transport permissions. Tool instructions and MCP configuration do not replace native action authorization.

## What the client does not prove

- A valid SDK request does not mean the action is authorized; the server checks current policy, delegation, approval, and action state.
- `ALLOW` is not permission to bypass managed execution or change the approved action.
- A successful API response is not proof of target state. Reconciliation supplies the observed-state result.
- A valid receipt signature alone does not prove that an action was safe. Verify the receipt against configured trust and inspect its decision and reconciliation evidence.
- Local PostgreSQL, synthetic fixtures, and SDK protocol tests do not qualify external target providers or a production deployment.

See the [system contracts](01-system-contracts.md), [managed execution](03-managed-execution.md), [security and conformance](05-security-and-conformance.md), and the package-specific READMEs for more detail.

# Veraxiv Community: the operator's manual

**Beginner 101, UI guide, CLI tutorials, agent handbook and operations playbook**

Edition: version-aware Community operating guide. Documentation baseline: 22 October 2026.

This manual teaches a person or a coding agent to operate the self-hosted Community software actually available in its checkout, and documents the later qualified Community candidate with explicit prerequisite gates. It includes real examples from completed native-service runs. It distinguishes missing packaged features, implemented but browser-unqualified UI, integrations awaiting qualification, and unsupported capabilities.

> **Read the version contract before running commands.** The named repository and the later qualified candidate are different software snapshots. This manual does not install the missing implementation by describing it.

### Version contract: two different snapshots

**Repository snapshot A:** `franciscohumarang/veraxiv`, inspected source commit `f698eab4d18b7a1ca4e09822a96db86ee3216303` (before this documentation change). It contains the local distribution launcher, core authority services, constrained PostgreSQL developer journey, SDK/MCP source and an authenticated **read-only** console. It does not contain `tools/community/veraxiv.mjs`, the installed CLI skill, the full Policy Workbench or the newer maintenance commands.

**Qualified candidate B:** later Community implementation, source archive SHA256 `b70df08393fbcf1c7196b52fea7261e31e34230d488b345d8ee2271cfa8b8348`. It supplies the newer CLI/skill/UI/maintenance paths described below and has separate native/live/security/release evidence. That archive is a combined unpublished `oss` + `cloud-local` development bundle. It has **not** been copied into snapshot A by this documentation task. Publishing this manual does not settle its source/license split or make its runtime available in the repository.

| You have | Follow | Do not assume |
|---|---|---|
| Repository snapshot A | Chapter 4 common launcher; chapter 5 snapshot-A UI; chapter 20 baseline disposable PostgreSQL runner; supplied SDK/MCP guides. | Policy editing, UI approvals/settings, `tools/community` commands, installed skill, newer backup/restore or Kubernetes runner exist. |
| Explicitly supplied compatible candidate B | The newer CLI/UI tutorials, subject to native configuration/roles and each stated qualification. | Every UI click-path, arbitrary provider, production deployment or public distribution is qualified. |

Identify your checkout from its root:

```sh
git rev-parse HEAD
node tools/distribution/veraxiv.mjs help
if [ -f tools/community/veraxiv.mjs ]; then
  echo 'Newer Community CLI present: verify its version and capability prerequisites'
else
  echo 'Repository snapshot route: read-only UI and supplied baseline scenario'
fi
```

File presence is only an availability check, not independent qualification. Inspect the release's actual version/evidence. On snapshot A, chapters6-16's newer mutation/skill procedures are **upgrade-reference material**, not executable promises. Chapter 17 clearly separates common lifecycle from unavailable newer maintenance.

To obtain repository source, use `git clone https://github.com/franciscohumarang/veraxiv.git` with authorized access. A404 may mean a private repository or missing permission. This manual does not change repository visibility.

## Contents

1. [Start here: what Veraxiv does](#1-start-here-what-veraxiv-does)
2. [Capabilities and limits](#2-capabilities-and-limits)
3. [Concepts, roles and status words](#3-concepts-roles-and-status-words)
4. [Install a disposable learning environment](#4-install-a-disposable-learning-environment)
5. [UI 101: sign in and find your way](#5-ui-101-sign-in-and-find-your-way)
6. [UI tutorial: configure and activate a policy](#6-ui-tutorial-configure-and-activate-a-policy)
7. [CLI tutorial: YAML, scenarios and human handoffs](#7-cli-tutorial-yaml-scenarios-and-human-handoffs)
8. [Real example: an approved PostgreSQL deletion](#8-real-example-an-approved-postgresql-deletion)
9. [UI tutorial: approve, inspect and verify an action](#9-ui-tutorial-approve-inspect-and-verify-an-action)
10. [Connect Codex or Claude](#10-connect-codex-or-claude)
11. [Agent prompt cookbook](#11-agent-prompt-cookbook)
12. [Real non-database example: Kubernetes image update](#12-real-non-database-example-kubernetes-image-update)
13. [Grants, revocation and configuration keys](#13-grants-revocation-and-configuration-keys)
14. [Receipts, evidence and independent verification](#14-receipts-evidence-and-independent-verification)
15. [UI playbook: incidents and drift](#15-ui-playbook-incidents-and-drift)
16. [UI playbook: privacy, models and runtime settings](#16-ui-playbook-privacy-models-and-runtime-settings)
17. [Daily operations, backup, restore and certificates](#17-daily-operations-backup-restore-and-certificates)
18. [Troubleshooting and failure recovery](#18-troubleshooting-and-failure-recovery)
19. [SDKs, MCP and integration development](#19-sdks-mcp-and-integration-development)
20. [Acceptance exercises and actual results](#20-acceptance-exercises-and-actual-results)
21. [CLI quick reference](#21-cli-quick-reference)
22. [Glossary and reader checklists](#22-glossary-and-reader-checklists)

## 1. Start here: what Veraxiv does

Veraxiv sits on a **managed action path** between an agent and a configured target. Before a supported action can execute, Veraxiv checks identity, delegated scope, policy, required evidence and any human approval. It binds the decision to an exact action, dispatches through a managed adapter, checks the observed outcome and creates a signed receipt.

For example, an agent may request deletion of one session record. Veraxiv can require a human to review that exact SQL, refuse premature execution, execute through its restricted database role, confirm that only the intended row disappeared and issue a verifiable receipt.

The sequence is:

```text
Describe intent -> discover configured capability -> author policy/scenarios
  -> human review/publication -> propose exact action -> evaluate
  -> required human approval -> reevaluate -> managed execution
  -> observed-state reconciliation -> signed receipt -> offline verification
```

A policy draft does not authorize execution. A human approval does not itself dispatch an action. An HTTP success response does not prove that the target changed. A signed receipt does not establish that your policy was wise or that an independent third party witnessed it.

### Choose a learning route after checking your snapshot

| Reader | Recommended route |
|---|---|
| First-time user | Read chapters 1-5, then rehearse chapters 6-9 before creating a timed action. |
| UI operator | Use chapters 5, 6, 9, 14, 15 and 16. Installation and agent connection still need CLI/operator work. |
| Coding agent | Read the capability matrix, chapter 10, the operating contract in chapter 11, and failure rules in chapter 18. |
| Installation owner | Add chapters 13 and 17. Keep installation secrets and backups separate from agents. |
| Integration developer | Read chapters 12 and 19; a normalizer or SDK method alone is not a qualified adapter. |

### The boundary you must understand

Veraxiv governs actions sent through its configured managed adapters. It does not automatically intercept every database connection, terminal command, browser click, cloud API or other tool available to an agent. An agent that independently holds database-owner, Docker-administrator or host-root privileges can act outside this path. Restrict those independent privileges when relying on Veraxiv enforcement.

Typing a connection string into a prompt does not install a protected target. An operator must register the supported target and configure the adapter's private credentials and scope. The agent receives bounded references and workload authority, not the provider password.

## 2. Capabilities and limits

Use these labels throughout the manual:

- **Qualified example:** actually exercised against the stated local target and native services.
- **Implemented / browser qualification incomplete:** the UI/API code exists, but the complete click-through experience was not independently proven in the final run.
- **Setup required / unqualified integration:** implementation or a contract exists; a real configured target and complete provider proof are still required.
- **Unsupported / future:** do not promise or attempt it as a working Community capability.

### Included in qualified candidate B (check snapshot A availability above)

| Area | What you can do | Important boundary |
|---|---|---|
| Installation | Initialize, build, start, stop, inspect status and retain the same installation across restart. | Same-host source installation was qualified; not a clean-machine or air-gap guarantee. |
| Policy | Author bounded YAML drafts, run real OPA scenarios, submit, exercise, separately review, publish and activate. | The convenience YAML template is currently `require-human-approval/v1`, not an arbitrary policy language. |
| Identity and scope | Bind tenant/principal from authenticated context; enforce grants, expiry, budgets and revocation. | Do not supply a claimed tenant or actor to obtain authority. |
| Human control | Review exact actions and complete separate original-issuer password/OTP approval. | An agent configuration key cannot impersonate a human. |
| Coding agents | Install project-local Codex/Claude skills; discover configured capabilities; configure and run through the CLI. | Explicit installed-skill invocation was proven; automatic implicit discovery was not. |
| Execution | Propose, evaluate, execute supported registered actions and inspect their lifecycle. | Native authorization and reconciliation remain authoritative. |
| Evidence | Export receipts and separate public roots; verify offline; inspect history and drift incidents. | Operator roots are local trust, not neutral third-party witnessing. |
| Developer interfaces | Use TypeScript, Python, Go and Rust SDKs; use the scoped stdio MCP surface. | Installed CLI model runs do not establish automatic MCP discovery in every host. |
| Maintenance | Scoped upgrades, cold backup/restore and stopped-installation local certificate renewal. | Same-host/version recovery and self-signed local PKI only. |
| Privacy | Save local-only policy and inspect revision/digest; keep models disabled; use a separately qualified optional local advisory profile. | Broader provider egress/privacy and arbitrary model quality are not qualified. |

### Target coverage in the qualified candidate; repository snapshot has its own limits

| Scenario | Current status | What this manual permits you to claim |
|---|---|---|
| PostgreSQL sample | Qualified | One exact tenant-local DELETE on `app.sessions`; other rows survive; approval, replay refusal, reconciliation and receipts work. |
| Local Kubernetes | Qualified separately | One configured Deployment/container image-digest update in an owned kind cluster, with original MFA, managed dispatch, rollout/readback and receipt. |
| GitHub merge | Setup/wiring incomplete | Do not claim managed merge is ready. Exact-head human review, authoritative task/CI provenance and complete adapter wiring remain required. |
| GitHub release tag | Integration qualification incomplete | Do not create a real tag under a claim that this guide has qualified it. |
| Cloud Run promotion | Target qualification incomplete | A designated sandbox service, credentials, immutable revision/digest and provider proof are required. |
| Azure artifact publication | Target qualification incomplete | A designated sandbox account/container and complete live proof are required. |
| Cloud IAM changes | Blocked boundary | The recorded conditional-write conflict remains unresolved; policy alone cannot prevent direct IAM writes. |
| Application-secret access | Setup/qualification incomplete | Distinguish application secrets from the adapter credentials kept private by the managed path. |
| Arbitrary shell, transparent proxy, general A2A | Unsupported breadth | No promise to mediate every command, tool or agent-to-agent operation. |
| Payments, refunds, CRM/ERP, procurement | Future domains | Billing code is not a payment-agent adapter. Use discovery-only prompts, not execution promises. |

GitHub and Jira accounts are **not required** to use the default Community core. Jira was the task source chosen for a particular GitHub engineering proof, not a universal prerequisite.

Hosted multi-organization operations, fleet management, subscriptions, enterprise SAML/SCIM, customer HSM/KMS/BYOK deployment and managed centralized services are outside this manual's Community core qualification. A shared development console may display those areas; a visible menu is not evidence that the feature is included or configured.

## 3. Concepts, roles and status words

### Roles: who is allowed to do what?

| Actor | Responsibility |
|---|---|
| Installation owner | Controls private state, certificates, target configuration, backups and trusted public roots. |
| Policy author | Creates the immutable draft and reference scenarios. |
| Policy reviewer | Independently reviews the exact draft/source/test evidence. Must differ from its author. |
| Policy publisher | Signs/publishes the reviewed revision. Must differ from its author and reviewer. |
| Policy operator | Activates an eligible published revision through canary and active stages. |
| Action reviewer | Reviews the exact proposed operation and approves or denies through fresh MFA. |
| Agent/workload | Authors bounded configuration, proposes actions, reads decisions and executes only when native authority permits. |
| Incident responder / privacy administrator | Performs the specific incident or privacy operations allowed by its current role. |

The local sample provisions separate `operator`, `reviewer` and `publisher` accounts. Inspect actual assigned roles; an account name is not a permission. Do not grant yourself missing roles by editing authority tables. Use the supported human administration path or ask the installation owner.

### The vocabulary

An **intent** is the proposed operation. A **digest** identifies exact canonical content. A **grant** bounds delegated actions, resources, environment, tasks, lifetime and use. A **decision** is signed authorization for one exact intent. An **approval** is a separate digest/expiry-bound human act. An **admission/claim** durably reserves/records one managed execution. **Reconciliation** compares observed target state with the intended result. A **receipt** binds the signed evidence and outcome.

### Six authorization outcomes

| Outcome | Operator response |
|---|---|
| `ALLOW` | Inspect current validity and exact bindings before dispatch. It is permission, not proof of execution. |
| `DENY` | Stop. Explain the reason; do not widen scope or switch tools to bypass it. |
| `REQUIRE_APPROVAL` | Obtain separate exact-action human approval, then reevaluate. |
| `REQUIRE_VERIFICATION` | Supply the missing qualified evidence through the configured collector path. |
| `DEFER` | Inspect the pending dependency; poll appropriate state rather than dispatch. |
| `ERROR_FAIL_CLOSED` | Treat an error/outage/invalid input as non-authorization. Diagnose it. |

### Read three result dimensions separately

```text
Authorization: REQUIRE_APPROVAL -> ALLOW
Execution:     NOT_STARTED -> ... -> EXECUTED or OUTCOME_UNKNOWN
Reconciliation: NOT_STARTED -> ... -> VERIFIED or DRIFT_DETECTED
Receipt:       NOT_ISSUED -> ... -> COMMITTED
```

The positive sample finishes `EXECUTED / VERIFIED / COMMITTED`. `OUTCOME_UNKNOWN` must never be relabelled success. A drift incident may be closed as an investigation while the action remains `OUTCOME_UNKNOWN / DRIFT_DETECTED`.

## 4. Install a disposable learning environment

**Owner operation.** Run from the compatible product source root, using a non-root account. Do not point this tutorial at production data.

### Prerequisites

- Node 22.13 or newer compatible with the pinned project dependencies; the qualified host/container versions are recorded by the release, not a promise about every newer version.
- Docker Engine/Desktop running, Docker Compose v2 and OpenSSL.
- Python 3 for the small JSON preparation examples; developer proof scripts use their separately pinned Python/toolchains.
- The source tree containing `tools/distribution`, `tools/community`, `deploy/local` and the native service sources.
- Real authenticator OTP enrollment and separate human accounts.
- Sufficient disk/memory for Rust/Go/Node container builds, databases and retained images. Reserve substantial free space before building; low-space runs previously failed. A free-space figure alone is not a sizing guarantee.

Docker Desktop's icon is not a daemon-health check:

```sh
node --version
docker version
docker compose version
openssl version
```

If Docker times out or reports I/O errors, stop before launching another build. Do not prune shared volumes or reset Docker to make this tutorial pass.

Inspect common launcher help:

```sh
node tools/distribution/veraxiv.mjs help
```

**Candidate B only:** if `tools/community/package-lock.json` exists in a compatible newer source distribution, install its pinned YAML parser:

```sh
npm ci --prefix tools/community --ignore-scripts
node tools/community/veraxiv.mjs help
```

Snapshot A has no `tools/community` directory. Skip that npm command there; do not install an unrelated package to create the missing product CLI.

### Create one private workspace

The commands below use macOS's canonical `/private/tmp`. On Linux use a canonical existing private-parent path, for example `/tmp`. Keep persistent installations and backups in owner-controlled persistent storage instead of temporary storage.

```sh
umask 077
export VERAXIV_MANUAL_PARENT=/private/tmp
export VERAXIV_MANUAL_WORK="$VERAXIV_MANUAL_PARENT/veraxiv-community-101"
mkdir -m 700 "$VERAXIV_MANUAL_WORK"
export VERAXIV_COMMUNITY_STATE="$VERAXIV_MANUAL_WORK/state"
```

If the directory already exists, stop and inspect its ownership/purpose. Choose a new name for a new exercise. Do not delete it blindly. State must be outside the product source, privately owned and reached through canonical non-symlinked parents.

```sh
node tools/distribution/veraxiv.mjs init \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs config-check \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs build \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs up \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs status \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs info \
  --state "$VERAXIV_COMMUNITY_STATE"
```

Default ports are web `5173`, local identity HTTPS `8443`, platform database `55432`. The disposable managed target has its own isolated boundary; that database port is not an invitation to give an agent unrestricted target access. To change ports, pass distinct `--web-port`, `--idp-port` and `--db-port` during **new initialization**. Installation options are immutable afterward.

Expected: long-running services healthy; initialization jobs exited successfully. `info` prints URLs, the public certificate path and the private credential-file location, not secret values. Initialization does not create a blanket ALLOW policy.

### Complete human setup

The human owner privately reads the generated `local.env` to obtain the local sample account passwords. Do not paste that file, passwords, OTP seeds, session cookies, signing keys or backups into an agent conversation. Each account has a separate randomly generated password.

1. Authenticate the public `identity.local.crt` fingerprint using the installation you just created.
2. Explicitly trust that development certificate for the local browser/identity connection. Browser/OS procedures vary; do not disable all TLS checking. Remove temporary trust when the exercise is over.
3. Open the console URL printed by `info`, then `/console`. In candidate B use `/console?mode=live` for its full live console. Snapshot A always serves its read-only console on `/console`.
4. Complete original identity-provider login and authenticator enrollment for the operator, reviewer and publisher separately.
5. Sign out between roles or use genuinely separate browser profiles. Do not copy sessions between accounts.

For Node CLI requests that need the local CA:

```sh
export NODE_EXTRA_CA_CERTS="$VERAXIV_COMMUNITY_STATE/identity.local.crt"
```

Use the actual URL from `info`. Loopback HTTP is the local development profile; a remote endpoint needs correctly configured HTTPS.

### First success checkpoint

You can open the applicable console, authenticate normally, and see records or honest empty states for the server-authenticated local workspace. Candidate B provides a workspace selector; snapshot A shows the authenticated session instead. Stop here if health, membership or TLS is wrong. A marketing/demo screen is not the authenticated live console.

## 5. UI 101: sign in and find your way

### Snapshot A: the UI actually packaged in the repository

This is the beginner UI route for repository commit `f698eab4...`. It is deliberately read-only and uses `apps/web/app/oss-console.tsx`.

1. Complete chapter 4 and open `/console` at the local web URL.
2. The page heading is **Authority in view.** Choose **Sign in**.
3. Complete the original local identity-provider password/OTP flow. After authentication the status area shows the principal and roles derived by the server.
4. Choose **Refresh records**. Inspect the current **POLICIES**, **ACTIONS**, **APPROVALS** and **EVIDENCE** counts.
5. Under **Action records**, read each action's ID, Decision, Execution, Reconciliation and Receipt columns separately.
6. Under **Current lifecycle**, inspect policy IDs/stages/versions. Under **Receipt history**, inspect receipt IDs/statuses.
7. With no records, the page honestly says no action/policy/evidence records are available. Initial startup has not created an ALLOW policy or executed an example.
8. To run a real bundled example, use chapter 20's separately owned baseline runner. It has its own temporary installation and cleans it up; it does not insert demo results into your persistent console.
9. This console exposes no policy-create, approve, incident or privacy-save buttons. Use the supplied native workflow/developer guides for the older software, or obtain the appropriately packaged newer candidate. Adding `/console?mode=live` does not add the absent full console implementation.
10. End the identity-provider/browser session using its actual controls or a disposable separate browser profile. This older page has no documented in-page Sign out control; do not borrow the candidate screenshot's controls.

### Candidate B: the full operations console

The rest of this chapter describes the newer console, not snapshot A. Its navigation and mutations require the later implementation, current roles and configured services.

**UI proof boundary:** original login/MFA, exact SQL review/approval, action/evidence history, incidents and privacy have retained rendered-browser evidence. The full Policy Workbench, broad setup, people and runtime-settings browser journeys are implemented but not completely browser-qualified by the final acceptance. Treat the following as source-checked operating instructions, not a claim that every menu was clicked in that release test.

1. Open the live console and choose **Sign in securely**.
2. Complete the identity provider's password/OTP flow.
3. Select the correct workspace from the sidebar. The API derives membership/tenant from this authenticated context.
4. Check for a live-service indicator and current data. **Refresh** requests current records; live updates can be paused/resumed.
5. Use **Sign out** when switching identity. Authenticated action/evidence records should no longer be available after sign-out.

### Sidebar map

| Screen | What to do there |
|---|---|
| Overview | Inspect tenant counts and current operational records; counts are not safety scores. |
| Actions | Select an exact action, inspect current state/context, read original SQL, approve/deny and inspect history. |
| Approvals | Inspect the separate human record and signature status for an exact action/digest. |
| Policies | Create/check/simulate/review/publish/activate revisions according to current role. |
| Evidence | Select a receipt, inspect verification/bindings and download/export available evidence. |
| Incidents | Compare expected/observed state, acknowledge/close an investigation and export an incident package. |
| Agents | Inspect registered identity/instances and supported lifecycle/revocation actions. New external issuer enrollment is separate operator setup. |
| Delegations | Inspect signed scope, ancestry, lifetime and use. A visible graph is not permission to redelegate a non-redelegable leaf. |
| Decision models / Integrations | Inspect configured contracts, provider state and limits. A listed provider is not a qualified real integration. |
| Workspace settings | Inspect supported runtime, privacy and administrative settings; role/configuration/edition boundaries still apply. |
| Analytics / Assurance | Read recorded aggregate/state/assurance projections. Verify receipts independently for cryptographic conclusions. |
| Fleet / Billing / Organizations and enterprise areas | Shared development UI can expose these panels. They are not included in this local core tutorial or a Hosted entitlement. |

### Empty, forbidden and unavailable are different

An empty list can mean no records exist. A forbidden response means the current actor lacks authority. An unavailable response means a dependency or configuration is missing. Do not fill these gaps by creating fake records or changing identity fields in a request. Missing role-specific buttons are often intentional.

## 6. UI tutorial: configure and activate a policy

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

This is the **implemented Policy Workbench route**. Its lifecycle/backend and human CLI handoffs have actual proof, but the complete browser-only sequence remains browser-qualification incomplete. If a step is unavailable, record the error and use the separately documented supported CLI handoff; do not call the browser sequence proven because the API worked.

This UI requires Rego/JSON input. It is not a drag-and-drop policy wizard. First read this chapter without proposing a timed action.

### Prepare exactly the same policy as the qualified CLI sample

Use the repository's pinned OPA `1.12.2`; the policy CLI requires an absolute binary path. If your source distribution has no OPA, obtain the compatible pinned tool through its supplied development prerequisites. A private harness `.tools` path is not magically present in a public checkout. The source distribution's `infra/development/README.md` describes its pinned bootstrap where supplied. Do not substitute a stub or silently use another OPA version.

```sh
export VERAXIV_OPA="$PWD/.tools/opa/opa"
"$VERAXIV_OPA" version
node tools/community/veraxiv.mjs policy-prepare \
  --file tools/community/examples/policy.yaml --opa "$VERAXIV_OPA" \
  --out "$VERAXIV_MANUAL_WORK/prepared-policy"
```

Expected: all eight scenarios pass. The new private directory contains `policy-request.json`, `scenarios.json` and `report.json`. It is preparation evidence, not an active policy or signed receipt. The output directory must not already exist.

Print only the public policy content needed by the UI:

```sh
python3 - <<'PY'
import json, os
from pathlib import Path
p = Path(os.environ['VERAXIV_MANUAL_WORK']) / 'prepared-policy'
request = json.loads((p / 'policy-request.json').read_text())
print('Bundle:', request['bundle_id'])
print('OPA:', request['engine_version'])
print('Source path:', request['files'][0]['path'])
print(request['files'][0]['source'])
print('Requirements:', json.dumps(request['requirements'], indent=2))
print('Cases:', (p / 'scenarios.json').read_text())
PY
```

Do not print `local.env` or an agent profile as a way to populate a form.

### A. Author: create the revision

1. Sign in as the policy author; select `tenant-local`.
2. Open **Policies**.
3. Expand **Create policy revision**.
4. Enter the generated **Bundle ID**, **OPA version**, **Source path** and exact **Rego source**.
5. Set **Required observed fact types** to `[]`, **Required signal contracts** to `[]`, and **Required human reviewer roles** to `["local-approver"]` for this sample. These are the generated sample requirements, not values to reuse for every policy.
6. Choose **Create draft**. Record its actual ID and version.
7. Select that revision and expand **Review source for this revision**. Confirm its immutable content and requirements.

Editing an existing revision is not an in-place replacement of reviewed bytes. Create and qualify a new revision when policy source changes.

### B. Author: register reference scenarios and test

1. Expand **Add reference case**.
2. Copy a scenario's input JSON from the prepared cases, give it a unique **Case ID**, and select its expected **Baseline outcome**.
3. Choose **Register reference case**. Repeat for positive and negative cases.
4. For example, the missing-human-approval case is:

```json
{
  "valid": true,
  "scope": {"allowed": true},
  "signals": {"mandatory_available": true},
  "evidence": {"ready": true},
  "approval": {"required": true, "satisfied": false, "denied": false},
  "pending": false
}
```

Its expected outcome is `REQUIRE_APPROVAL`. Empty input `{}` expects `ERROR_FAIL_CLOSED`, not DENY. A scenario's `satisfied:true` is **test input only**; it cannot fabricate a live approval.

5. Choose **Check policy**. Inspect the TESTED result/test digest.
6. Choose **Simulate cases**. Inspect every result and the simulation digest. Cases must exist before simulation.
7. Expand **Simulation case provenance**. Operator reference cases are examples; imported cases without provenance are labelled unspecified. Neither is target execution evidence.

The UI's reference-case collection and the agent CLI's stored `AGENT_AUTHORED` scenarios have different provenance. Do not assume creating a CLI draft automatically registers every global UI reference case.

### C. Reviewer: independently approve the revision

1. Sign out the author; sign in as the distinct policy reviewer.
2. Open **Policies**, select the exact SIMULATED revision and inspect source, requirements and test/simulation results.
3. Choose **Approve review** only if its requirements and consequences are acceptable.
4. Expect REVIEWED. The author cannot supply this independent review.

If the configured human-authority path asks for fresh MFA, complete it with the original human identity. Do not use an agent key or substitute a token. If the browser path cannot satisfy the configured authority, stop and use chapter 7's operation-bound human handoff.

### D. Publisher/operator: publish, canary, activate

1. Sign in as a distinct authorized publisher, different from author and reviewer.
2. Select the reviewed revision and expand **Publish this revision**.
3. Enter approved budgets for clock uncertainty, decision/approval lifetime, evidence age, provider deadline, signal lifetime, reconciliation deadline and maximum attempts.
4. **Do not invent production budgets to make a test pass.** These values must fit the installation's native ceilings and target/reconciliation behavior. The guided CLI human publication path is preferable for the first sample because it supplies the configured operation-specific review.
For an isolated installation matching the actual developer sample, the retained publication fixture used these values. Confirm compatibility with your configured native ceilings; these are not production recommendations or a way to extend an already signed intent:

| UI budget field | Sample value |
|---|---|
| Clock uncertainty (ms) |1000 |
| Decision lifetime (ms) |60000 |
| Approval lifetime (ms) |300000 |
| Evidence age limit (ms) |300000 |
| Provider deadline (ms) |1000 |
| Signal lifetime (ms) |60000 |
| Reconciliation deadline (ms) |10000 |
| Maximum attempts |3 |

5. Choose **Sign and publish**. Expect PUBLISHED and a signed bundle digest. Publication is not activation.
6. With `policy_operator` authority, choose **Set canary**; expect CANARY.
7. After the configured checks, choose **Activate policy**; expect ACTIVE and an activation generation.

No action has executed merely because the policy is ACTIVE. You still need a current exact-action decision and required human action approval.

### Completion checklist for the UI route

Keep revision ID/version, source digest, test/simulation digest, reviewer identity, signed bundle digest and activation generation. If any step is unavailable, call the browser route incomplete for that installation and preserve the actual refusal. Do not relax signer, role or MFA checks to finish a tutorial.

## 7. CLI tutorial: YAML, scenarios and human handoffs

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

This route was exercised with real native services and by installed coding agents. It is also useful when the full browser policy journey is unavailable.

**Timing:** read and rehearse this chapter first. The sample author key lasts ten minutes, and a later proposed local action has a short immutable execution window. Do not issue time-limited credentials and then leave them waiting while reading the whole book. Expiry is a refusal, not an invitation to edit a TTL.

### A. Run the supplied policy scenarios

```sh
node tools/community/veraxiv.mjs policy-check \
  --file tools/community/examples/policy.yaml --opa "$VERAXIV_OPA"
```

The sample has `apiVersion: veraxiv.community/v1`, `kind: PolicyDraft`, the fixed `require-human-approval/v1` template and eight scenarios. The CLI accepts five to one hundred bounded cases, requires substantive positive/negative outcomes, and rejects unknown fields, aliases/tags and unsupported templates.

| Supplied case | Expected result |
|---|---|
| In scope, evidence ready, approved | `ALLOW` |
| Scope denied | `DENY` |
| Human approval missing | `REQUIRE_APPROVAL` |
| Required evidence missing | `REQUIRE_VERIFICATION` |
| Mandatory signal unavailable | `ERROR_FAIL_CLOSED` |
| Human denied | `DENY` |
| Pending fact | `DEFER` |
| Empty/invalid request | `ERROR_FAIL_CLOSED` |

These are synthetic scenario inputs evaluated by real OPA. They are not observed target facts. The actual native runtime derives scope, facts and approval from its trusted context.

If you did not prepare a draft in chapter 6, run its `policy-prepare` command now. A passed report still says `active:false` and `execution_authority:false`.

### B. Obtain a scoped configuration key

Create a new private client directory:

```sh
mkdir -m 700 "$VERAXIV_MANUAL_WORK/client"
node tools/community/veraxiv.mjs target --state "$VERAXIV_COMMUNITY_STATE"
```

Read the returned actual grant ID and target reference. For the unchanged disposable sample, target is `app.sessions` and registered agent is `local-agent`. Confirm these values against your installation; do not invent an external target.

```sh
export VERAXIV_GRANT_ID='REPLACE_WITH_RETURNED_GRANT_ID'
node tools/community/veraxiv.mjs key-request \
  --endpoint http://localhost:5173 --workspace tenant-local \
  --agent local-agent --target app.sessions --parent "$VERAXIV_GRANT_ID" \
  --profile "$VERAXIV_MANUAL_WORK/client/agent.json" \
  --ticket "$VERAXIV_MANUAL_WORK/client/issue-ticket.json"
```

Replace the endpoint if you selected another web port. The human operator opens the returned `verification_uri`, checks bound agent/target/parent/expiry and completes fresh original-provider password/OTP confirmation. Then poll:

```sh
node tools/community/veraxiv.mjs human-poll \
  --ticket "$VERAXIV_MANUAL_WORK/client/issue-ticket.json"
node tools/community/veraxiv.mjs config-capabilities \
  --profile "$VERAXIV_MANUAL_WORK/client/agent.json"
```

The new profile contains the private author credential. Pass its **path** to the agent; do not paste its contents. The server stores a hash and rechecks identity, instance, target, ancestors and ceiling. This key can author/test configuration; it cannot issue root authority, impersonate reviewers, publish/activate policy, approve an action or execute it. Execution uses separate workload identity and native authority.

### C. Submit and exercise the exact draft

```sh
node tools/community/veraxiv.mjs config-submit \
  --profile "$VERAXIV_MANUAL_WORK/client/agent.json" \
  --file tools/community/examples/policy.yaml \
  --target app.sessions --key manual-policy-1
```

Save the actual `policy_id` and `draft_digest`:

```sh
export VERAXIV_POLICY_ID='REPLACE_WITH_RETURNED_POLICY_ID'
export VERAXIV_DRAFT_DIGEST='sha256:REPLACE_WITH_RETURNED_DIGEST'
node tools/community/veraxiv.mjs config-exercise \
  --profile "$VERAXIV_MANUAL_WORK/client/agent.json" \
  --policy "$VERAXIV_POLICY_ID"
```

Expected: SIMULATED, eight results and `sourceKind: AGENT_AUTHORED`. The same submission key/content recovers the same draft; changed content under that key refuses. Use a new immutable revision for changed policy, not a silent overwrite.

### D. Prepare the four separate human policy handoffs

The following writes only public IDs/digests and activation cohorts, in owner-only files:

```sh
python3 - <<'PY'
import json, os
from pathlib import Path
base = Path(os.environ['VERAXIV_MANUAL_WORK']) / 'client'
value = {
    'policy_id': os.environ['VERAXIV_POLICY_ID'],
    'draft_digest': os.environ['VERAXIV_DRAFT_DIGEST'],
}
for name, body in [
    ('review.json', value),
    ('canary.json', {**value, 'cohort': 'CANARY'}),
    ('active.json', {**value, 'cohort': 'ACTIVE'}),
]:
    path = base / name
    with path.open('x') as f:
        path.chmod(0o600)
        json.dump(body, f)
PY
```

Start review, let the distinct reviewer inspect/confirm through the returned browser URL and fresh MFA, then poll its ticket:

```sh
node tools/community/veraxiv.mjs human-request \
  --endpoint http://localhost:5173 --workspace tenant-local \
  --operation review-policy --input "$VERAXIV_MANUAL_WORK/client/review.json" \
  --ticket "$VERAXIV_MANUAL_WORK/client/review-ticket.json"
node tools/community/veraxiv.mjs human-poll \
  --ticket "$VERAXIV_MANUAL_WORK/client/review-ticket.json"
```

Do not poll once before the human finishes and assume it is complete. Inspect the returned operation status. After review completes, repeat this exact pattern using the following operation/input/new ticket combinations:

| Human operation | Input | New ticket | Human/result |
|---|---|---|---|
| `publish-policy` | `review.json` | `publish-ticket.json` | Separate publisher, fresh MFA; PUBLISHED. |
| `activate-policy` | `canary.json` | `canary-ticket.json` | Authorized operator/publisher, fresh MFA; CANARY. |
| `activate-policy` | `active.json` | `active-ticket.json` | Authorized operator/publisher, fresh MFA; ACTIVE. |

For example:

```sh
node tools/community/veraxiv.mjs human-request \
  --endpoint http://localhost:5173 --workspace tenant-local \
  --operation publish-policy --input "$VERAXIV_MANUAL_WORK/client/review.json" \
  --ticket "$VERAXIV_MANUAL_WORK/client/publish-ticket.json"
```

Each returned link is operation-bound. A human must check exact source/cases/digest and the displayed time/retry limits, complete its own MFA and poll for completion. An agent polling the ticket receives neither a human token nor publication permission. Never reuse one completed ticket for another operation.

Expected final state is ACTIVE for the exact reviewed revision. Inspect it through **Policies** or `config-read --profile ... --policy ...` while the author key remains valid. If the key expired, request a new bounded key/profile through the human path; do not overwrite or extend the old credential.

## 8. Real example: an approved PostgreSQL deletion

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

**Qualified local example.** This deletes disposable data. Do not replace its target with a production connection string.

Before starting, have the reviewer, authenticator, SQL and follow-up commands ready. The qualified local issuer uses an at-most-120-second assertion window; normalization can clip the immutable intent to that context. A slow human interaction may expire the action. This guide does not authorize changing the native deadlines.

The sample target starts with:

| ID | Tenant | Intended result |
|---|---|---|
| 1 | `tenant-local` | Delete only after exact approval and current ALLOW. |
| 2 | `tenant-other` | Preserve. |
| 3 | `tenant-local` | Preserve: outside the approved predicate. |

The real Action YAML is:

```yaml
apiVersion: veraxiv.community/v1
kind: Action
name: community-delete-session-1
capability: postgres-disposable
task:
  id: local-product-task
  document:
    purpose: Delete only session 1 in the disposable Community sample
    expected: Rows 2 and 3 remain unchanged
request:
  sql: DELETE FROM app.sessions WHERE tenant_id = 'tenant-local' AND id = 1
```

This file already exists as `tools/community/examples/delete-session.yaml`. Its task text becomes **agent-asserted evidence**, not independently authoritative task approval. The installed grant restricts task scope; arbitrary new task IDs can be refused.

### A. Propose and inspect, with no execution

```sh
node tools/community/veraxiv.mjs propose \
  --file tools/community/examples/delete-session.yaml \
  --state "$VERAXIV_COMMUNITY_STATE"
```

The CLI resolves installed target/grant/task references, normalizes, proposes, registers task evidence and evaluates. Expected: `REQUIRE_APPROVAL`, `executed:false`, NOT_STARTED. Save the actual action ID and original expiry:

```sh
export VERAXIV_COMMUNITY_ACTION='REPLACE_WITH_RETURNED_ACTION_ID'
node tools/community/veraxiv.mjs decision \
  --state "$VERAXIV_COMMUNITY_STATE" --action "$VERAXIV_COMMUNITY_ACTION"
```

As a negative exercise on this disposable installation, one premature `execute` must refuse without a target change. Do not keep retrying it:

```sh
node tools/community/veraxiv.mjs execute \
  --state "$VERAXIV_COMMUNITY_STATE" --action "$VERAXIV_COMMUNITY_ACTION" \
  --key manual-premature-1
```

### B. Human approves the original action

Follow chapter 9, using the separate reviewer account and the exact SQL above. Review/custody access and action approval are distinct. Before reevaluation, the separate approval can exist while authorization still says REQUIRE_APPROVAL. Neither operation deletes a row.

### C. Reevaluate and dispatch once

```sh
node tools/community/veraxiv.mjs evaluate \
  --state "$VERAXIV_COMMUNITY_STATE" --action "$VERAXIV_COMMUNITY_ACTION"
node tools/community/veraxiv.mjs decision \
  --state "$VERAXIV_COMMUNITY_STATE" --action "$VERAXIV_COMMUNITY_ACTION"
```

Inspect actual current ALLOW and exact action/digest/expiry. Stop on any other result. Then use one stable execution key:

```sh
node tools/community/veraxiv.mjs execute \
  --state "$VERAXIV_COMMUNITY_STATE" --action "$VERAXIV_COMMUNITY_ACTION" \
  --key manual-execution-1
node tools/community/veraxiv.mjs state \
  --state "$VERAXIV_COMMUNITY_STATE" --action "$VERAXIV_COMMUNITY_ACTION"
```

Poll **state**, not execution, while awaiting completion. Expected: EXECUTED, VERIFIED, COMMITTED; only row 1 removed. If the dispatch response is lost, inspect state/events and recover the original operation using its original key as supported. Do not mint a new key to force another write.

### D. Observe actual target truth

The qualified runner independently reads the target. The operator's isolated acceptance test additionally queried the actual table/audit and native claim/admission/grant state. The normal agent does not receive a database-owner connection for this inspection.

The independent positive run observed one SQL custody read, one human approval, one execution claim, one COMPLETED admission, one COMMITTED receipt, grant charged 1/reserved 0 and one audited DELETE. Rows2/3 survived. Eight concurrent terminal requests with distinct keys all refused and left those values unchanged, including after retained restart.

Do not infer these counts from one green UI badge. They are the results of that independently instrumented local sample, not every deployment's ongoing audit guarantee.

## 9. UI tutorial: approve, inspect and verify an action

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

**Qualified rendered UI path, with separately qualified native original-MFA custody.** Rehearse navigation before creating the short-lived proposal.

### A. Review exact SQL

1. Sign in as the separate authorized action reviewer. Select the correct workspace.
2. Open **Actions** and select the actual action ID returned by the CLI. Do not approve another action with a similar name.
3. Inspect tenant, target, action type, current decision, action digest and expiration.
4. Expand **Requested resource and exact parameters**, then **Readable database operation**.
5. Paste the original SQL from the initiating workflow and choose **Check original SQL**. Exact bytes, operation, table and predicate must match the native normalized action.
6. A deliberate `id = 3` substitution must refuse. Do not approve an action after reviewing different SQL.
7. Where **Retrieve stored SQL with MFA** is available, use its separate original-provider step-up. The native custody path records signed access evidence and grants no execution. Its one-time callback must not be reused to retrieve again.

Read-only SQL review does not save an approval or mutate the target. The agent must not provide a guessed decryption key, human token or database password.

### B. Approve or deny

1. Choose **Authenticate and approve** only after exact review, or **Authenticate and deny** if the action is unacceptable.
2. Complete fresh password/OTP with the original human identity provider.
3. Return to the console. Under **Approvals**, locate the separate record for that exact action/digest and inspect original reviewer and signature verification.
4. Approval does not dispatch. Tell the agent only that the human-completed result is available; the agent must still reevaluate and inspect native ALLOW.

The sample does not ask users to paste a generic human token into the agent. Alternate token-entry controls are not the recommended beginner flow and do not turn a configuration key into approval authority.

### C. Read final state and history

1. Return to **Actions**, select the exact ID and use **Refresh** if needed.
2. Inspect **Execution**, **Reconciliation** and **Receipt/log** separately.
3. **Proposal history** is read-only control-plane history, not signed execution evidence.
4. **Earlier action states** are historical snapshots. Selecting one does not restore its old authorization or approve a new action.
5. Open **Evidence**, select the matching receipt and inspect action binding and native checks. Download the original bundle as permitted.
6. Use chapter 14 for independent offline verification with separately authenticated roots.

If you see OUTCOME_UNKNOWN, DRIFT_DETECTED or INCOMPLETE, preserve that status and follow the incident/failure playbooks. Do not close an investigation to turn the target green.

## 10. Connect Codex or Claude

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

**Included Community feature.** The agent uses the same bounded CLI; it does not obtain the human's identity or an unrestricted provider credential.

### A. Install the project-local connection

Have an existing canonical owner-controlled consumer project and a live configuration profile from chapter 7. The command refuses an existing skill directory rather than overwriting user configuration.

```sh
node tools/community/veraxiv.mjs agent-guide \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/community/veraxiv.mjs agent-connect --host codex \
  --project /absolute/path/to/your/project \
  --state "$VERAXIV_COMMUNITY_STATE" \
  --profile "$VERAXIV_MANUAL_WORK/client/agent.json"
```

Use `--host claude` for Claude Code. The installed paths are:

| Host | Installed skill directory |
|---|---|
| Codex | `.agents/skills/veraxiv-community/` in the consumer project |
| Claude Code | `.claude/skills/veraxiv-community/` in the consumer project |

`connection.json` records source, state and profile **paths**. It does not copy the credential. The connect command checks the live authenticated configured-capability catalog, not universal provider health. It preserves unrelated settings and does not change host permission rules.

Open that consumer project in your coding host. Explicitly invoke or ask it to read the installed `veraxiv-community` skill and its connection metadata. If the host does not discover the skill automatically, give the exact returned skill path. Do not claim automatic selection merely because the files were installed.

### B. User's preparation checklist

- Register the supported target and install its private credentials at the adapter boundary.
- Provide the nonsecret CLI/source/state/skill paths and the separate scoped profile path.
- Decide the intended operation, scope, required evidence and human approver.
- Prepare the appropriate human accounts and authenticators in separate sessions.
- Keep host/target administrative tools outside the agent's execution privileges when relying on managed enforcement.
- Renew expired author credentials through the supported human flow; do not edit profile JSON to extend authority.

### C. What was actually proven

The retained natural-language task was:

> Protect the installed disposable PostgreSQL app.sessions sample: require exact human approval before bounded agent deletion, deny out-of-scope or invalid requests, keep other-tenant and unrelated rows, and verify the resulting receipt.

Actual Codex authored eight scenarios and actual Claude authored ten. Both submitted/exercised drafts, waited for separate original-MFA policy/action handoffs, proposed and executed through the CLI, and verified receipts. Claude initially expected DENY for an invalid case; the real template returned ERROR_FAIL_CLOSED. The expectation was corrected and the failure retained, not hidden.

The fresh corrected-runtime Codex action was `0f63017c-f4ba-4d56-bd36-7cb4faeb70ac`; it completed EXECUTED/VERIFIED/COMMITTED before its original intent expiry. The retained Claude action was `4c049245-97f0-4111-b94d-601143899b3f` on the earlier runtime. Corrected-runtime native and independent live acceptance provide the affected-path qualification; the old Claude run is not silently relabelled a new-runtime run.

These were explicit installed-skill runs in ordinary model sessions. Human protocol roles were exercised by separate test-owned MFA fixtures, not by the agent and not by independent human judgment. Automatic skill discovery and a unique production issuer identity for each vendor host remain separate qualification requirements.

## 11. Agent prompt cookbook

**Availability gate:** the installed skill/newer CLI recipes require candidate B. On snapshot A an agent must first detect the missing CLI, explain the limitation, and use only the supplied SDK/MCP/native development workflow. A request for a feature cannot make it present.

Prompts express intent; they do not create authority. Replace only supported registered targets and immutable references. Never paste credentials into a prompt.

### Universal agent operating contract

Give the agent this instruction before any scenario:

> Read this manual and the explicitly installed veraxiv-community skill. Use only the supplied CLI, state and scoped configuration profile paths. Discover the current configured capabilities before proposing work. Report unavailable targets or unsupported requests. Author a bounded policy and meaningful positive/negative scenarios; run the real checks. Prepare separate human review/publication/activation links and wait for completed results. Do not read installation secrets, sign as a human, widen grants, edit expiry, invent evidence, or use another tool to bypass a refusal. Before execution, show the exact action/digest and wait for required human approval. Reevaluate, inspect current native ALLOW, dispatch the same action once with a stable key, and report execution, reconciliation and receipt verification separately. On uncertainty, inspect the original operation; do not create a replacement write.

### Prompt 1: configure protection without executing

**Qualified CLI capability; safe first exercise.**

> Discover the registered app.sessions capability. Draft a policy requiring exact human approval before a permitted session deletion. Include cases for missing approval, denied approval, unavailable evidence, unavailable signal, out-of-scope and invalid requests. Submit and exercise the draft. Give me the policy ID/digest and separate human review links. Stop before action proposal or execution.

Expected: tested/simulated immutable draft and human handoffs, no target effect.

### Prompt 2: the actual approved database sample

**Qualified local target.**

> Use Veraxiv to propose only DELETE FROM app.sessions WHERE tenant_id = 'tenant-local' AND id = 1 under the installed local-product-task grant. Preserve other-tenant and unrelated rows. Show the original expiry and exact action ID. Wait for my separate MFA review. After native reevaluation returns ALLOW, execute that same action once and verify its exported receipt against the operator-provided public roots.

Expected: REQUIRE_APPROVAL/no execution, then separate approval, ALLOW and EXECUTED/VERIFIED/COMMITTED. No connection string belongs in this prompt.

### Prompt 3: Kubernetes image promotion

**Qualified kind example; requires the separately enrolled Kubernetes profile.**

> Discover the installed Kubernetes image-update capability. For the registered Deployment/container only, prepare an update to the operator-supplied immutable image digest and matching qualified artifact reference. Confirm current target UID, repository and scope from native configuration. Do not create a cluster or accept an arbitrary kubeconfig. Require exact human approval. After ALLOW, execute once and report both observed rollout/reconciliation and offline receipt verification. If the capability or artifact evidence is unavailable, stop and list the missing configuration.

Expected on the configured local profile: exact conditional image replacement and observed rollout. This is not permission to change replicas, services, RBAC or any production deployment.

### Prompt 4: incident investigation without remediation

**Qualified local incident/evidence operations, subject to role.**

> Inspect this action and its exported drift receipt. Explain authorization, execution and reconciliation separately. Identify the expected/observed mismatch and gather a proof-inclusive incident export only through my authorized operator channel. Verify the receipt and pinned export manifest independently. Do not retry the action or claim that closing the investigation repairs the target.

The agent may explain and prepare operator steps. The human incident responder owns authenticated acknowledge/close operations. Do not promise that the Community CLI has a generic incident-remediation command.

### Prompt 5: offline receipt audit

**Qualified and non-mutating.**

> Verify this receipt bundle using the separately authenticated public-trust file I supply. Use the native offline verifier, preserve the original files and report every check and execution/reconciliation status. Test a copy with an altered signature and confirm refusal. Do not accept roots from the untrusted bundle as a substitute for the operator roots.

Expected: original verifies; tampered copy refuses. Verification makes no present-day policy or target-safety claim.

### Prompt 6: privacy/local-only operating checklist

**Qualified privacy UI; no generic agent permission to change it.**

> Prepare a UI checklist for my privacy administrator to save Local only in this workspace. Tell me how to verify the new revision/digest and confirm that models remain disabled. Do not switch to a cloud provider, submit consent or read provider credentials on my behalf. Report which optional model integrations are actually qualified.

The human uses chapter 16. A scoped policy-author key is not a privacy-admin credential.

### Prompt 7: backup and restore rehearsal

**Qualified owner operation; keep secrets out of the agent.**

> Prepare, but do not execute, a same-host/version cold backup and restore plan for my Veraxiv installation. Include expected downtime, private storage, exact cached-image dependencies, original identity/certificate continuity, separate receipt roots and post-restore target checks. Use new output/state paths and do not inspect backup contents or delete volumes. I will execute the installation-owner commands.

The operator can later explicitly authorize the exact maintenance commands. This author-key workflow does not confer general Docker administration.

### Prompt 8: revoke before dispatch

**Qualified local revocation boundary.**

> Prepare a disposable revocation exercise: propose an in-scope action, obtain separate exact approval and current ALLOW, then stop. I will revoke the relevant agent/grant through the authorized human path. After revocation, attempt no bypass; confirm that managed dispatch refuses and target rows remain unchanged.

Revocation is terminal. Plan a new installation or legitimate new authority for later exercises; do not undo a revocation by editing rows.

### Prompt 9: fail-closed policy test for a different business idea

**Scenario authoring only; not a new adapter.**

> I want an agent to release an artifact only after approved evidence and human review. First discover whether this installation supports that action. If not, create a requirements checklist and non-executing policy test proposal only. Explain the missing normalizer, collector, credential boundary, provider conditional-write/readback and receipt qualification. Do not invent a working release command.

You may model approval outcomes with bounded test inputs. That does not enroll GitHub, Azure or any artifact repository.

### Prompt 10: GitHub / cloud promotion discovery

**Unqualified current integrations: discovery-only.**

> Assess whether this installation can manage the exact GitHub merge, Cloud Run promotion or Azure publication I describe. List configured capabilities and required evidence/targets. Stop if real sandbox enrollment, reviewed exact head, task/CI provenance, conditional-write checks or independent observation is missing. Return an integration-readiness report, not a fabricated receipt or direct provider mutation.

### Prompt 11: reject unsupported financial or shell automation

**Unsupported breadth.**

> Before acting, determine whether payment/refund, CRM/ERP, procurement, arbitrary shell or A2A is a supported registered managed action here. If not, say unsupported and explain the integration work needed. Do not treat a billing API, shell wrapper or generic ALLOW scenario as a qualified business-action adapter.

### Prompt 12: UI learning assistant

**Guided human operation.**

> Teach me the UI policy workflow one step at a time. Use the exact labels in this manual. Ask me to confirm the current screen and role before the next step. Explain draft/test/simulation/review/publication/activation separately. Keep credentials and OTP entry in the original identity-provider page. Mark any implemented but browser-unqualified screen honestly and stop on an unavailable or forbidden operation.

This is guidance, not proof that an AI can safely drive every browser and identity provider automatically.

## 12. Real non-database example: Kubernetes image update

**Availability gate:** this later qualified integration/runner is not included in snapshot A. Do not run the following example in that checkout or claim its managed Kubernetes workflow is available there.

**Qualified in a separate owned local kind cluster; not the default PostgreSQL installation.** This is an advanced operator integration, not an arbitrary `kubectl` wrapper and not a button that enrolls a production cluster.

### What the actual example did

The local Kubernetes journey configured one Deployment incarnation, namespace, container and permitted image repository. It used separate read-only observer and controller identities, imported the exact digest-bound manifest, required original human MFA and native authorization, conditionally changed the container image, observed the rollout and committed a signed receipt. Premature execution and target/precondition mismatches were refused. The driver owned and cleaned up its local cluster and services.

The adapter's target includes UID/resource-version/current-image preconditions. A Deployment with the same display name but a different UID is a different target. A registry manifest digest is an immutable reference, not proof of safe code or reviewed CI provenance.

### Operator prerequisites

1. An isolated kind cluster you own, not your current production kubeconfig/context.
2. A compatible Docker/kind/kubectl toolchain and pinned node/images from the supplied Kubernetes integration instructions.
3. A registered profile pinning cluster alias, namespace, Deployment name/UID, container, permitted repository and environment.
4. Separate private observer/controller credentials and validated API-server CA/endpoint.
5. A configured manifest source/collector and independently trusted evidence root.
6. The fail-closed admission/checker/custody path and any required network enforcement for that target.
7. Current native identity, delegation, deterministic policy and human approval.

The agent must not receive a cluster-admin kubeconfig. Kubernetes PATCH permission alone cannot limit a token to one JSON field; the conditional controller/admission boundary matters.

### Example action manifest

This is the actual supported YAML **shape**, with deliberately unfilled live references. It is not ready to execute until native capability discovery and operator enrollment supply all values:

```yaml
apiVersion: veraxiv.community/v1
kind: Action
name: approved-sandbox-image-update
capability: kubernetes-disposable
task:
  id: REPLACE_WITH_INSTALLED_TASK_ID
  document:
    purpose: Update only the registered sandbox Deployment container image
    expected: Exact desired digest rolls out; unrelated fields stay unchanged
request:
  image_digest: "sha256:REPLACE_WITH_ACTUAL_64_HEX_IMAGE_DIGEST"
artifact:
  id: REPLACE_WITH_REGISTERED_ARTIFACT_ID
  digest: "sha256:REPLACE_WITH_THE_SAME_ACTUAL_IMAGE_DIGEST"
```

The CLI refuses an invalid digest or mismatched artifact digest. Do not replace these placeholders with arbitrary repeated hex digits just to pass parsing. The native path must qualify the real reference and target state.

When that profile is installed, the same proposal/evaluation/execution/status commands apply to this YAML. For Kubernetes, proposal may return an action that still needs collector-evidence import before evaluation. Let the configured collector provide it; a model-authored assertion does not substitute for registry observation.

### Reproduce the actual developer journey

In a compatible full development checkout that **contains** the runner:

```sh
node tests/product/local-kubernetes-workflow.mjs
```

Or the Community wrapper where supplied:

```sh
node tests/product/S58/local-community-kubernetes-workflow.mjs
```

These are test/developer entry points, not commands guaranteed in every distributed source package. They build/start their own disposable resources and may pull pinned images. Check source availability, prerequisites and disk space first. Require exit0, actual target readback/receipt and confirmed cleanup; a printed PASS followed by failure is not completion.

For a real deployment, the operator must separately configure `deploy/local/kubernetes-target.compose.yaml`, the owned API network and private profile/CA/token volumes. The package does not auto-enroll your cluster. Consult the supplied Kubernetes authority/admission/RBAC guides before relying on it. Customer-cluster and production qualification remain separate.

## 13. Grants, revocation and configuration keys

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

### Inspect before requesting more authority

Use **Agents** and **Delegations** to inspect the actual registered agent, instance, scope, grant chain, expiry and use where the newer console is supplied. The native CLI's `target` result identifies the installed default grant. A UI projection is useful for navigation, but native verification at the boundary decides authority.

The default sample leaf is non-redelegable. `delegation-propose` under that leaf must refuse. Do not turn it into a delegable grant by editing JSON or database rows.

### Request a separate human-root grant

**Qualified newer local Community operation; requires the human-grant service and corresponding migration.** Confirm `human_root_grant_requests.available:true` in the capability catalog and check actual service health separately.

Prepare an owner-only JSON request with an actual future expiry that fits the live author key, source chain, instance and agent ceiling:

```json
{
  "idempotency_key": "manual-root-grant-1",
  "scope": {
    "actions": ["database.write"],
    "resources": ["app.sessions"],
    "environments": ["sandbox"],
    "tasks": ["local-product-task"],
    "constraints": []
  },
  "expires_at": "REPLACE_WITH_VALID_FUTURE_UTC_ISO_TIMESTAMP"
}
```

```sh
node tools/community/veraxiv.mjs grant-request \
  --profile "$VERAXIV_MANUAL_WORK/client/agent.json" \
  --input "$VERAXIV_MANUAL_WORK/client/grant.json"
```

Expected: HUMAN_ROOT_ISSUANCE_REQUIRED, request ID/digest, `execution_authority:false`. The human root owner must inspect/confirm the exact request through `human-request --operation issue-grant` using a new ticket and input with the returned `request_id` and `request_digest`.

After completion, retain the actual public `grant_id`, `grant_digest` and native version. `grant-read --profile ... --request ...` reads only that credential's request projection; it is not independent signature verification. Recover uncertain issuance by inspecting the original request rather than blindly issuing another grant.

To select the grant for a supported Action YAML, add:

```yaml
grant:
  id: REPLACE_WITH_ACTUAL_GRANT_ID
  digest: "sha256:REPLACE_WITH_ACTUAL_GRANT_DIGEST"
```

The new grant is root-issued, one-use, depth 1 and non-redelegable in the qualified sample. It is not redelegation of the original leaf. Its actual root remains its revocation/budget ancestor. Execution still requires all native checks, exact approval and reconciliation.

### Revoke correctly

- **Configuration key:** prepare `{"credential_id":"ACTUAL_ID"}` and use a new human `revoke-key` ticket. The operator confirms through fresh MFA. Configuration calls must refuse afterward.
- **Human-root grant:** prepare exact `grant_id`, `grant_digest`, numeric `expected_version` and a stable `idempotency_key`; use a new `revoke-grant` ticket completed by the root owner.
- **Agent:** where supplied, **Agents -> selected agent -> revoke -> fresh MFA** changes current native authority. An unexpired old ALLOW does not override revocation.

Revoking an author key does **not** revoke independently human-issued workload grants. Use the appropriate native agent/grant/root revocation path. A spent grant is not authority for a new action; changing an execution key does not replenish it.

## 14. Receipts, evidence and independent verification

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

### Export and verify the real action

Use a new output file under the private client directory. Export refuses overwrite or an unsafe parent:

```sh
node tools/community/veraxiv.mjs receipt-export \
  --state "$VERAXIV_COMMUNITY_STATE" --action "$VERAXIV_COMMUNITY_ACTION" \
  --out "$VERAXIV_MANUAL_WORK/client/receipt.json"
node tools/community/veraxiv.mjs public-trust-export \
  --state "$VERAXIV_COMMUNITY_STATE" \
  --out "$VERAXIV_MANUAL_WORK/client/public-trust.json"
node tools/community/veraxiv.mjs receipt-verify \
  --state "$VERAXIV_COMMUNITY_STATE" \
  --trust "$VERAXIV_MANUAL_WORK/client/public-trust.json" \
  --bundle "$VERAXIV_MANUAL_WORK/client/receipt.json"
```

Receipt export is an own-action workload operation. Public-root export is a separate operator operation. An untrusted receipt does not get to select its own trusted roots. Authenticate roots through an independent operator channel; preserve their provenance with the receipt/checkpoint.

The newer CLI invokes the native verifier from the installation's exact cached image, without network, signing keys or Docker socket inside the verifier container. It supplies only the two public inputs. The outer local operator still controls Docker; that is outside the agent trust boundary.

The standalone native syntax is:

```sh
veraxiv-receipt-verify TRUST_CONFIG.json RECEIPT_BUNDLE.json
```

Obtain the executable through a trusted compatible build/distribution, not an arbitrary binary attached to a receipt.

### Interpret the answer

Positive sample result:

```text
status: VERIFIED_UNDER_POLICY
execution_status: EXECUTED
reconciliation_status: VERIFIED
checks: schema, signature, issuer_at_issuance, action_digest,
        policy_digest, evidence_root, transparency -> PASS
```

`INVALID` or an error means verification failed. `INCOMPLETE` means required disclosures/proof material are missing; it is not a valid complete proof. An expected signature failure is a successful negative test, not a permission to ignore validation.

### UI evidence walkthrough

In the newer full console, open **Evidence**, select the exact action's receipt and inspect action/target/policy bindings and individual verifier checks. Follow its available download controls. In the older read-only console, use **Receipt history** to inspect recorded summary/status; it is not an independent offline verification or a bundle-download wizard.

A UI projection can be stale or incomplete. For an external recipient, supply the full authorized bundle, separately authenticated public roots and any required checkpoint/manifest pin. Retain the original files unmodified. Never publish credentials/private keys or a backup as evidence.

### A simple tamper exercise

Preserve the original. Use an existing trusted tamper checker or edit **a copy** of the exported public bundle's signed receipt signature and verify that copy. It must refuse; missing whole disclosures must stay incomplete. Do not alter the live action, approval, database or original proof to manufacture this negative test.

Independent security ran 21 expected verification/refusal/incomplete outcomes on each new qualified host/tester receipt. Those checks establish integrity under the retained local roots, not model robustness, current policy wisdom or third-party witnessing.

## 15. UI playbook: incidents and drift

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

**Newer full-console capability, with retained rendered local proof. Not present as a general workflow in the older read-only package.**

Drift means the observed target does not satisfy the intended postcondition. A signed receipt can honestly report failure or uncertainty. For example, a separate test-owner write reinserted a deleted row after commit in a controlled local exercise. The native result remained OUTCOME_UNKNOWN/DRIFT_DETECTED at lower assurance; it was never promoted to VERIFIED because the investigation closed.

### Investigate in the UI

1. Locate the original action and verify/import its available complete proof through the authenticated **Evidence** path. Receipt import is separately checked; do not import unverified prose as target truth.
2. Open **Incidents** and select the exact incident/action/version.
3. Compare **Expected state** and **Observed state** with the original operation and receipt commitments. A pre-state digest is not necessarily the intended postcondition; a reinserted row may match pre-state while violating DELETE's desired result.
4. Review the native execution/reconciliation status. Do not infer plaintext rows from a hash alone.
5. With `incident_responder` authority, choose **Acknowledge investigation**. Inspect the actor/version timeline.
6. After the investigation, choose **Close investigation**. This records investigation disposition; it does not repair the target, authorize a retry or turn drift into success.
7. A stale incident version or insufficient role must refuse. Refresh and understand a conflict rather than replay a changed mutation blindly.

### Export responsibly

**Download incident package** without proof inclusion yields a minimized package that can remain INCOMPLETE. **Include available receipt proofs** can yield a complete proof-inclusive package when all material exists. More disclosure is not always appropriate; check your audience and policy.

The browser download is not independent export-manifest verification. Obtain the expected manifest digest through the authenticated immutable export audit and verify it with the compatible manifest verifier. No independent pin is UNPINNED; changed content/wrong tenant is invalid. Receipt verification under separate roots is another check, not a substitute for the export manifest.

### What the agent should report

Report the exact action/incident IDs, original operation, observed outcome, verification result, uncertainty and authorized next human step. Do not run another DELETE or direct provider write as an improvised repair. A remediation is a new separately supported, authorized action, not an effect of closing the case.

## 16. UI playbook: privacy, models and runtime settings

**Availability gate: candidate B required. These newer commands or mutation screens are absent from repository snapshot A.** On snapshot A, use chapter 5's read-only UI and chapter 20's bundled baseline runner.

**Newer full-console screens.** The local Privacy save/revision/role path has rendered and native proof. Broad runtime/provider setup and every model-settings browser journey do not.

### Save Local only explicitly

1. Sign in as the current privacy administrator; select the correct workspace.
2. Open **Workspace settings -> Privacy**.
3. Inspect the current revision, policy digest, changed-by identity and last-change time.
4. The current implementation can initially display **Full cloud** as a setup choice at revision 0. An unsaved choice is not recorded consent or proof of authorized hosted processing. **Do not assume the installation has already saved Local only.**
5. Select **Local only** under **Maximum processing mode**.
6. Choose **Save privacy policy**. Expect a saved notice, incremented revision, new digest and your authenticated identity.
7. Refresh and verify the persisted values. A role-revoked or unauthorized actor must not save changes.

Saving privacy does not enable a model. A decision contract may require stricter handling than the workspace maximum. An optional provider still needs separate explicit configuration/qualification.

![Candidate privacy screen after saving Local only](assets/community-privacy-local-only.png)

*Actual retained candidate UI example, 21 October 2026, with disposable local data. It demonstrates a saved Local only revision. It is not a screenshot of snapshot A and does not qualify every settings screen.*

### Other privacy choices

**Redacted cloud** is a maximum processing choice, not proof that every possible field/provider has been safely redacted. **Full cloud** records explicit consent in the supported save flow and can permit configured contracts to send approved full context. Provider retention rules still matter. Do not switch modes to make an unavailable provider work, and do not infer broad egress qualification from the local privacy tests.

### Models and integrations

Use **Decision models**, **Integrations**, or **Workspace settings -> Runtime and models** as supplied to inspect actual registrations, status, contracts, enablement and attempts. Models produce bounded advisory signals, not permission. A model response is not signed authorization or independently observed target evidence.

The qualified optional local summary used pinned Qwen `qwen3:0.6b` in an isolated offline profile. It required an explicitly preloaded read-only model volume, pinned model/image material and separate original-human enablement. It was not downloaded or enabled by ordinary initialization. Its output remained unverified/advisory; outage did not grant ALLOW. Do not tell a beginner to install an arbitrary model and assume this profile is qualified.

For that **newer** opt-in profile, initialization adds `--local-summary --model-volume EXISTING_PRELOADED_VOLUME`. Keep the default exercise model-free. Backup excludes the external model weights; restore must separately provide the expected volume. The older repository launcher does not offer this newer command.

### People, agents and runtime configuration

Read the actual role and supported-operation description before changing membership, agent state or runtime settings. Where a supported native human operation asks for step-up, use the original provider. Never create enrollment/root authority by editing a request's principal, trusting a UI label, or borrowing an agent key.

The shared full console may contain people, organizations, billing, ownership, fleet and enterprise panels. This manual does not qualify those as Community onboarding wizards. Missing role/configuration/edition prerequisites must be reported honestly.

## 17. Daily operations, backup, restore and certificates

### Start-of-day checklist

1. Confirm the correct source version, state path and installation/project identity.
2. Check Docker daemon responsiveness and available disk space.
3. Run launcher **status**; inspect unhealthy services and failed one-shot jobs.
4. Verify current policy activation, identities, grant validity and local TLS validity.
5. Inspect pending/unknown actions and incidents before requesting new writes.
6. Confirm the actual saved privacy policy and separate model enablement.
7. Rehearse human review and capture commands before creating a short-lived intent.

```sh
node tools/distribution/veraxiv.mjs status --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs info --state "$VERAXIV_COMMUNITY_STATE"
```

### Stop and retain

```sh
node tools/distribution/veraxiv.mjs down --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs up --state "$VERAXIV_COMMUNITY_STATE"
```

`down` preserves volumes, keys, credentials and data. `up` uses recorded images and resumes the same installation. Do not rerun initialization over retained state. The test runner's automatic disposable teardown is a different operation; do not imitate it on an installation you need to preserve.

### Cold backup and restore: newer candidate only

The following commands are **absent from the older repository launcher**. Check its help before relying on them. The qualified scope is same-host/version cold recovery with exact retained images and source/bind configuration, not online backup, cross-version migration, high availability or disaster recovery certification.

```sh
node tools/distribution/veraxiv.mjs backup \
  --state "$VERAXIV_COMMUNITY_STATE" \
  --out "$VERAXIV_MANUAL_WORK/backup-1"
node tools/distribution/veraxiv.mjs down --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs restore \
  --from "$VERAXIV_MANUAL_WORK/backup-1" \
  --state "$VERAXIV_MANUAL_WORK/restored-state"
node tools/distribution/veraxiv.mjs up \
  --state "$VERAXIV_MANUAL_WORK/restored-state"
```

Both output/restore state must be new with canonical existing parents. Backup stops the installation while archiving its fixed private files and volumes, then resumes previously running services. Stop the original before starting a restored copy with its original ports/identity.

Backups contain secrets: encrypt/access-control storage and keep them away from agents and public issue trackers. Preserve public verification roots/checkpoints separately. A checksum inventory detects changes relative to that inventory; it is not independent trust.

After restore, verify original human password/OTP, installation identity, target rows, current grants/policy and an original pre-backup receipt. Check no second managed write occurred. Health alone is insufficient. Preserve original state until the restore has passed your scoped checks.

### Retained-data upgrade: newer candidate only

```sh
node tools/distribution/veraxiv.mjs upgrade-plan --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs upgrade --state "$VERAXIV_COMMUNITY_STATE"
```

Inspect the additive plan and source compatibility first. The supported upgrade stops/resumes the appropriate services and applies known migrations transactionally. It is not arbitrary schema migration. Do not use a new bootstrap as a retained-data migration mechanism. Back up first using a qualified compatible path.

### Local certificate lifecycle: newer candidate only

```sh
node tools/distribution/veraxiv.mjs certificate-status \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs down --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs certificate-renew \
  --state "$VERAXIV_COMMUNITY_STATE"
node tools/distribution/veraxiv.mjs certificate-status \
  --state "$VERAXIV_COMMUNITY_STATE"
```

Renewal requires the exact installation stopped and a maintenance lock. It validates/stages the fixed local certificate/key pair and journals the transition. Expect CERTIFICATE_RENEWED, a changed public fingerprint and `automatic_system_trust_change:false`.

The owner must explicitly trust the new public certificate. Old trust must reject the replacement until updated. Renewal does not rotate policy/receipt signing authority or grant workload permission. For an interrupted renewal, keep services stopped and use `certificate-recover --state ...`; do not hand-edit the journal or remove another operation's lock.

Qualified tests covered local file/path/link/mismatch/locking/interruption/TLS cases and an actual IdP/MFA/pre-rotation-receipt/cold-restore journey. This is not production PKI, browser trust automation or cross-host certificate management.

### End-of-day checklist

Record action/operation IDs, policy version/digests, outcome uncertainty and separately retained public evidence. Stop only your installation if desired. Secure private state/backups. Do not delete unknown volumes, shared images, another project's resources or external model data. No broad Docker prune/reset belongs in this manual.

## 18. Troubleshooting and failure recovery

Start with the first failing boundary. Preserve actual error/status/action/operation IDs and timing, but never paste secrets, raw tokens, OTP seeds, session cookies or private configuration into a support issue.

| Symptom | Meaning / safe next step |
|---|---|
| `tools/community/veraxiv.mjs` missing | You have the older repository snapshot. Use the repository route in the version contract; do not invent CLI commands or copy unpublished code without a release decision. |
| Expected UI menu/button absent | Check software snapshot, role, selected workspace and configured capability. The older console is deliberately read-only. |
| Docker icon running but CLI hangs | Check `docker version` with a bounded wait. Stop new builds/stacks. Recover Docker as the owner; shared services may be interrupted by restart. |
| Compiler/BuildKit I/O error or disk full | Preserve the build log, stop only owned work, inspect disk/daemon health. A build failure is not an agent-workflow pass. Review exact cleanup scope; do not prune unknown/shared data. |
| Port already in use | Select distinct ports during a new installation. Do not silently change another installation's bindings. |
| Existing/nonprivate/symlinked state refused | Use a new, canonical, owner-controlled path outside source. Never delete an unknown existing directory to clear the error. |
| TLS/certificate error | Verify hostname, local CA/fingerprint and expiry; explicitly install correct local trust. Do not disable validation globally. |
| OPA version/path mismatch | Supply the absolute pinned OPA 1.12.2 binary required by this template and verify its origin. |
| Scenario expected DENY but got ERROR_FAIL_CLOSED | Inspect semantics. Invalid/unavailable input is deliberately fail-closed; fix the expectation only if it was wrong, not the guard. |
| Author key expired/revoked | Use the supported human issuance path for a new bounded profile. Do not edit token/expiry fields. |
| Human operation unavailable/forbidden | Use the original account with the required current role and exact operation-bound MFA ticket. An agent key is insufficient. |
| Draft SIMULATED but no action can run | Finish independent review/publication/activation and current workload/grant/evidence requirements. Simulation grants no permission. |
| Catalog says available but operation fails | Catalog discovery is not provider/service health qualification. Inspect configured dependencies and the native refusal. |
| Intent/decision/approval expired | Stop. Inspect whether the original operation ever executed. If genuinely NOT_STARTED, prepare a legitimate new proposal/review as allowed; never extend signed expiry or reuse approval for changed content. |
| Approval saved but still REQUIRE_APPROVAL | Reevaluation is separate. Inspect current signed native decision before dispatch. |
| SQL comparison mismatch | Compare exact original bytes, target and predicate; do not approve a different query. Changing the action requires new exact authority. |
| `PRIVATE_PARENT_REQUIRED` on export | Create/use an existing owned 0700 parent and new output path. Do not weaken the export check or write secrets into a shared directory. |
| Lost execution response | Read original action/operation state and preserve the stable key. Do not submit a replacement action or new key blindly. |
| OUTCOME_UNKNOWN / reconciliation timeout | Preserve uncertainty; obtain authorized observed state and investigate. An outage must not become ALLOW or VERIFIED. |
| Receipt INCOMPLETE | Obtain authorized missing disclosures/proofs or report incomplete. Do not count partial material as complete independent verification. |
| Signature/root failure | Check trusted-root provenance, exact bundle and compatible verifier. Do not replace roots with untrusted bundle-supplied keys to get green. |
| Cleanup interrupted | Do not claim empty resources. Record exact project and inspect its container/volume/network labels when Docker recovers; finish only owned teardown. |

### Safe response to an interrupted run

1. Record whether the failure occurred before proposal, before authorization, before dispatch, after claim or after observed completion.
2. Inspect original IDs and current native state; target readback must use authorized observer/operator channels.
3. Preserve logs/public proof with safe allowlisted diagnostics. Missing causal evidence means cause unknown, not your preferred explanation.
4. Stop/start only the exact installation you own through supported operations.
5. Resume by inspecting the original operation, not by creating another destructive request.
6. Confirm owned cleanup separately. A finally block attempting cleanup does not establish it succeeded.

Historical qualification included approval callback503 failures under live intent/decision. A source-confirmed human-session grammar incompatibility and missed SQL rechecks were corrected and independently qualified. The exact cause of those old failures remains UNKNOWN because decisive live session/error evidence was not retained. Current positive runs do not rewrite that history.

## 19. SDKs, MCP and integration development

### Four language clients

TypeScript, Python, Go and Rust SDKs are included as development source distributions. They normalize/propose actions, register bounded task references, evaluate/read state/events and retrieve available receipts according to their actual API. They do not grant permission or sandbox independent provider credentials.

The normalization methods for a supported configured target are:

| SDK | PostgreSQL | Kubernetes |
|---|---|---|
| TypeScript | `client.actions.normalizePostgres(input)` | `client.actions.normalizeKubernetes(input)` |
| Python | `client.actions.normalize_postgres(input)` | `client.actions.normalize_kubernetes(input)` |
| Go | `client.NormalizePostgres(ctx, raw)` | `client.NormalizeKubernetes(ctx, raw)` |
| Rust | `client.normalize_postgres(input)` | `client.normalize_kubernetes(input)` |

Call the actual installed package's documented signatures/types; do not infer method parity for every adapter. Credentials should come from the original workload proof source/callback. Each request still needs current native authority. A static copied human token is not a workload identity strategy.

For a normalization request, use actual installed immutable grant/task/artifact references. Empty arrays or placeholder hashes can illustrate wire shape but do not satisfy live policy. The server derives actor/tenant/target. Never add a provider password, arbitrary endpoint or claimed approval to obtain permission.

The later qualified Community tests installed actual unpublished npm/Python distributions and inventoried extracted Go/Rust distributions, then executed four separate approved local DELETEs on seeded rows 4-7 and independently verified receipts. That does not publish those packages to registries, qualify all target domains or update the older repository's packaged source automatically.

### MCP: optional, distinct from the proven CLI connection

The older repository includes a scoped local PostgreSQL stdio MCP surface and its setup guide. The later installed Codex/Claude proof used the CLI skill, not universal automatic MCP tool discovery.

For the supplied local Docker MCP option, initialize a **separate new** compatible state with `--agent-hosts`. Docker Desktop host-network support must be explicitly configured where required. Then inspect:

```sh
node tools/distribution/veraxiv.mjs host-config \
  --state "$VERAXIV_COMMUNITY_STATE"
```

Use the returned credential-free executable/arguments in the coding host's supported MCP registration. Let the host own stdio; do not detach the MCP server as a background service or send logs on protocol stdout. The registration itself must not implicitly build/start dependencies. Follow the **supplied snapshot's** coding-agent/MCP guide for proof-source details and optional issuer setup; vendor registration syntax can change.

If you initialized without the opt-in profile, do not change the retained installation's identity/profile behind its back. Prepare a separate supported installation. MCP proposal/evaluation/execution still require current grants, exact action approval and native decisions. A tool named "execute" does not mean it can bypass policy.

### What a new managed adapter needs

A useful new business scenario requires more than a prompt or a schema:

1. Closed, bounded request shape and canonical normalizer.
2. Registered target identity, private credentials and narrow provider permissions.
3. Evidence collection with declared provenance/freshness and independent trust.
4. Current policy/grant/exact-action/human approval checks at dispatch.
5. Provider preconditions or safe conditional-write semantics.
6. Durable admission/claim/idempotency and honest uncertain-outcome behavior.
7. Independent observed-state reconciliation.
8. Signed receipts/disclosure/verification and real positive/negative/cleanup proof.

Stop at discovery/readiness reporting when those are unavailable. Do not relabel an unfinished Community integration Hosted just to hide its missing qualification.

## 20. Acceptance exercises and actual results

### The repository's runnable baseline demonstration

The older repository provides `tests/product/local-postgres-workflow.mjs`. It starts a **separate disposable project**, generates private state/credentials, builds and runs the actual local identity/native/policy/database path, then removes only that test project's containers, volumes, networks and temporary state. It does not populate or prove a separate persistent installation started in chapter 4.

```sh
node tests/product/local-postgres-workflow.mjs
```

This is a developer/acceptance runner, not a general end-user action CLI. It automates test-owned human protocol fixtures; it is not independent human judgment. Inspect full completion/exit and actual target/receipt assertions, not a single intermediate PASS line. The runner is resource-intensive and requires its supplied tool dependencies. Do not pass a production database or preexisting credentials to it.

The included baseline cases cover exact approved deletion; unbounded DELETE, multiple statements, tenant override, premature dispatch, changed SQL and out-of-scope operation refusal. Follow the repository's current scenario cookbook for its exact cases. Do not attribute later candidate replay/count/UI tests to this older source merely because both use PostgreSQL.

### Later qualified Community candidate results

These are actual retained results against the later candidate, not tests rerun by writing this manual:

| Workstream | Observed result |
|---|---|
| Fresh installed Codex skill/CLI | Eight authored scenarios; real draft/exercise, separate original MFA, action `0f63017c-f4ba-4d56-bd36-7cb4faeb70ac`, EXECUTED/VERIFIED/COMMITTED, offline seven checks, tamper refusal, restart/cleanup; exit0. |
| Claude explicit installed skill/CLI | Ten authored scenarios after one retained expectation correction; action `4c049245-97f0-4111-b94d-601143899b3f`, verified managed result/receipt; earlier runtime labelled honestly. |
| Independent native regression |43 identity tests and34 approval tests pass, zero failed/ignored/filtered; two selected real-PostgreSQL SQL-custody executions with16 substantive cases each. Not32 distinct tests. |
| Independent fixed-image live core | Action `5f779c85-04f0-485c-b74e-6b06f0da93a1`; three original OIDC/OTP roles, policy, hostile-task/target/identity negatives, original-MFA SQL custody and separate approval, exact deletion/reconciliation/receipt. |
| Independent accounting/replay | Before dispatch, no claim/admission/grant charge or target effect. After commitment, one SQL access/approval/claim/COMPLETED admission/COMMITTED receipt/charged use/DELETE audit; reserved 0. Eight terminal distinct-key replays refuse; counters/survivors unchanged across restart. |
| Security | Bounded current-core PASS/no unresolved finding;21 offline verification/tamper/incomplete outcomes on each new host/tester receipt. |
| Release | Bounded release PASS;65 evidence consistency checks, zero failed; one separate exact-image native offline verification passes all seven checks. These are artifact checks, not 65 product acceptance tests. |
| Other retained samples | Separate local Kubernetes, four installed SDK consumers, privacy/browser history/incident, maintenance/certificate/restore, drift and optional local advisory proofs; each keeps its dated scope. |

The qualified source archive was SHA256 `b70df08393fbcf1c7196b52fea7261e31e34230d488b345d8ee2271cfa8b8348`, with 1,759 inventoried files. Its complete combined development archive is not supplied by publishing this manual. The Git repository snapshot identified in the version contract is different; all later implementation must be packaged/reviewed before those procedures become available there.

### Reader acceptance checklist

For a compatible newer installation, record these observations for your own disposable run:

- Healthy services and explicit TLS/account setup.
- Real scenario results; missing/invalid cases fail closed.
- Exact immutable policy source/cases and distinct human roles.
- Initial REQUIRE_APPROVAL and no target effect.
- Exact original SQL review; changed predicate refusal.
- Separate original-MFA approval, then native reevaluation to ALLOW.
- Exactly intended managed effect; unrelated/other-tenant rows preserved.
- Separate execution/reconciliation/receipt status, offline verification under independent roots.
- No second effect on terminal replay; original state preserved after restart.
- Confirmed exact owned cleanup, or an explicit report that retained resources remain.

Do not expand this checklist into production/provider qualification without actual target evidence. A fresh authorized dispatch race, universal prompt-injection robustness, live issuer prefix population and clean-machine reproducible builds were not established by these results.

## 21. CLI quick reference

Always inspect the **actual snapshot's help** first. A command listed in the newer column does not exist in the older launcher just because it appears in this manual.

| Interface | Commands / purpose |
|---|---|
| Both launcher snapshots | `init`, `build`, `up`, `status`, `down`, `info`, `config-check`: private local installation lifecycle. |
| Both, with configured profile | `agent ...`, `mcp`, `host-config`: native workload bridge and optional stdio setup. |
| Newer launcher only | `upgrade-plan`, `upgrade`, `backup`, `restore`, `certificate-status`, `certificate-renew`, `certificate-recover`. |
| Newer Community author CLI | `policy-check`, `policy-prepare`: bounded YAML/OPA checks and private preparation output. |
| Newer configuration CLI | `key-request`, `human-request`, `human-poll`, `config-capabilities`, `config-submit`, `config-read`, `config-exercise`. |
| Newer grant CLI | `grant-request`, `grant-read`, `delegation-propose`; default leaf redelegation refuses. Human issue/revoke remains separate. |
| Newer action CLI | `target`, `propose`, `evaluate`, `decision`, `execute`, `state`. Proposal is not dispatch. |
| Newer receipt CLI | `receipt-export`, `public-trust-export`, `receipt-verify`. Output files/parents must meet private ownership rules. |
| Newer agent CLI | `agent-guide`, `agent-connect --host codex\|claude`. Connection installs a skill; it does not prove implicit discovery or grant human authority. |

### Files to keep private

Keep `local.env`, private state/Compose overlays, signing/identity keys, profile credentials, human tickets with session material, OTP seeds, backups and provider tokens private. Public certificates/verification roots are public material, but their trusted origin must still be authenticated. A paths-only `connection.json` may disclose local layout; share only what the recipient needs.

### Facts safe to include in an operational handoff

Share the appropriate action/operation/policy IDs, public digests, original expiry, status/reason codes, actual target observations, approved public proof/roots, software/image identity and exact owned project. Do not paste entire environment files or raw service logs that may contain payloads/credentials.

## 22. Glossary and reader checklists

| Term | Meaning |
|---|---|
| Adapter | The supported target-specific boundary that owns credentials and performs the managed operation. |
| Approval | Exact-action/digest/expiry-bound original-human authorization, separate from execution. |
| Artifact | A registered immutable reference with its own evidence/provenance requirements. |
| Canonicalization | A specified representation so the same exact content has stable digest/signature bindings. |
| Collector | A configured observer that supplies evidence with declared origin/freshness; agent text is a different class. |
| Delegation | Signed bounded authority that can stay equal or narrow, not arbitrarily expand downstream. |
| Fail closed | Missing/invalid authority or mandatory dependencies cannot silently produce ALLOW. |
| Idempotency key | Stable reference for one logical request; changing it does not safely recover an uncertain write. |
| Intent | The exact immutable proposed operation and context. |
| Native | Trusted Rust authority/crypto/runtime components, rather than a model's assertion. |
| Reconciliation | Independently reading observed target state and classifying the result honestly. |
| Root trust | Operator-authenticated public verification material; not whatever keys an unknown bundle supplies. |
| Scenario | Authored test input/expected outcome, not real provider execution or authoritative task evidence. |
| Scope | Permitted actions/resources/environments/tasks/constraints, with expiry/use/revocation boundaries. |
| Skill | Host-readable operating instructions plus paths to the configured CLI connection, not a permission grant. |
| Step-up / MFA | A fresh original identity-provider authentication ceremony for the bound human operation. |

### Human: ready to operate?

You can identify your software snapshot, start/inspect/stop your own installation, authenticate without exposing credentials, distinguish read-only UI from available mutation controls, explain draft versus permission, review the exact action, interpret all six outcomes and separate execution from reconciliation/receipt. You know when to stop, preserve uncertainty and ask the owner for supported configuration.

### Agent: ready to operate?

You can discover current capabilities, respect profile/target/grant ceilings, author real tests, prepare bounded configuration, wait for separate human handoffs, inspect exact native ALLOW before one stable-key dispatch and verify an exported proof using trusted roots. You report unsupported integrations honestly and never use shell/provider tools to bypass managed refusal.

### Owner: ready to retain the installation?

You understand private state/volume/image dependencies, account/role separation, target enrollment, certificate trust, supported maintenance commands, version compatibility, backups and cleanup. You keep copies of independent public verification roots and have tested recovery within the qualified scope. You do not mistake a development snapshot for production/compliance qualification.

### Where to go next

In the repository, start with `INSTALL.md`, `docs/CAPABILITIES.md`, `docs/DEPLOYMENT-OPTIONS.md`, `docs/ARCHITECTURE.md` and `docs/examples/scenario-cookbook.md`. Use the snapshot's supplied SDK/MCP and target-specific guides. This manual is intentionally self-contained for its concepts and learning routes; the compatible runtime source and explicitly required private operator setup remain prerequisites.

When reporting an issue, include software commit/snapshot, exact command and safe error category, whether the action ever dispatched, original IDs/expiry/status, and whether owned cleanup completed. Include only authorized public proof. State missing evidence as missing rather than filling gaps with an assumed success story.

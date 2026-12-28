# Attach an exact task reference with an SDK

The SDKs expose a shared operation for attaching the original task document to an already proposed action:

| Language | Helper |
|---|---|
| TypeScript | `client.actions.registerTaskReference(actionId, { task_id, document })` |
| Python | `client.actions.register_task_reference(action_id, task_id, document)` |
| Go | `client.RegisterTaskReference(ctx, actionID, taskID, json.RawMessage(document))` |
| Rust | `client.register_task_reference(action_id, task_id, &document)` |

The proposal must already contain the matching task ID and canonical content digest. The action must belong to the authenticated workload and remain eligible for task ingestion. The current task operation is used by the local demonstration profile; it is not a general ticket, CI, or QA evidence collector.

Example task content:

```json
{
  "purpose": "Remove one expired sandbox session",
  "ticket": "LOCAL-481",
  "accepted_conditions": ["Only session 1 in tenant-local changes"]
}
```

The content is agent asserted. It does not prove that a ticket exists or was approved, establish CI/QA success, show that an action is safe, or create execution authority. Policy decides which evidence classes and sources it accepts.

Each helper captures and bounds the JSON object, computes the canonical SHA-256 digest, and verifies the returned action/task binding and exact trust class. A claim of stronger trust is rejected. Caller mutation during credential or network callbacks must not change the captured content. Mutation requests are not automatically retried after an ambiguous network failure.

For the runnable target flow, see [the local database walkthrough](local-managed-database.md). For the complete evidence model, see [System contracts](../01-system-contracts.md).

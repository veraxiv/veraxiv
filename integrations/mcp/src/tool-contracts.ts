/** Public discovery metadata only. Enforcement remains in the Rust gateway;
 * MCP hints and this inventory never authorize an invocation or upstream call. */
export type ToolProfile = "postgres" | "cloud-run" | "aws-s3";
type Effect = "read" | "stage-proposal" | "attach-agent-evidence" | "evaluate" | "managed-execution";
export type ToolContract = Readonly<{
  name: string;
  version: "1.0";
  effect: Effect;
  action_types?: readonly ("database.write" | "database.delete" | "deploy.promote" | "deploy.rollback" | "storage.publish")[];
  normalizer?: "postgres-destructive-sql/1.0" | "gcp-cloud-run/1.0" | "aws-s3/1.0";
}>;
export function toolContracts(profile: ToolProfile, options?: { cloudRunInvestigation?: boolean; cloudRunRollback?: boolean; awsS3Inspection?: boolean }): readonly ToolContract[] {
  if (profile === "aws-s3") {
    const action_types = Object.freeze(["storage.publish" as const]);
    const s3Base: ToolContract[] = [
      Object.freeze({name: "veraxiv_propose_s3_publish", version: "1.0" as const, effect: "stage-proposal" as const, action_types, normalizer: "aws-s3/1.0" as const}),
      Object.freeze({name: "veraxiv_get_action", version: "1.0" as const, effect: "read" as const}),
      Object.freeze({name: "veraxiv_evaluate_s3_publish", version: "1.0" as const, effect: "evaluate" as const, action_types}),
      Object.freeze({name: "veraxiv_execute_s3_publish", version: "1.0" as const, effect: "managed-execution" as const, action_types}),
      Object.freeze({name: "veraxiv_get_receipt", version: "1.0" as const, effect: "read" as const}),
    ];
    if (options?.awsS3Inspection) {
      s3Base.push(Object.freeze({name: "veraxiv_inspect_s3_target", version: "1.0" as const, effect: "read" as const}));
    }
    return Object.freeze(s3Base);
  }
  const database = profile === "postgres";
  const action_types = database
    ? Object.freeze(["database.write" as const, "database.delete" as const])
    : Object.freeze(["deploy.promote" as const]);
  const base: ToolContract[] = [
    Object.freeze({name: database ? "veraxiv_propose_database" : "veraxiv_propose_release", version: "1.0" as const,
      effect: "stage-proposal" as const, action_types,
      normalizer: database ? "postgres-destructive-sql/1.0" as const : "gcp-cloud-run/1.0" as const}),
    Object.freeze({name: "veraxiv_get_action", version: "1.0" as const, effect: "read" as const}),
    ...(database ? [Object.freeze({name: "veraxiv_attach_task_reference", version: "1.0" as const,
      effect: "attach-agent-evidence" as const})] : []),
    Object.freeze({name: database ? "veraxiv_evaluate_database" : "veraxiv_evaluate_release",
      version: "1.0" as const, effect: "evaluate" as const, action_types}),
    Object.freeze({name: database ? "veraxiv_execute_database" : "veraxiv_execute_release",
      version: "1.0" as const, effect: "managed-execution" as const, action_types}),
    Object.freeze({name: "veraxiv_get_receipt", version: "1.0" as const, effect: "read" as const}),
  ];
  if (!database && options?.cloudRunInvestigation) {
    base.push(
      Object.freeze({name: "veraxiv_inspect_cloud_run_service", version: "1.0" as const, effect: "read" as const}),
      Object.freeze({name: "veraxiv_query_cloud_run_errors", version: "1.0" as const, effect: "read" as const}),
    );
  }
  if (!database && options?.cloudRunRollback) {
    base.push(
      Object.freeze({name: "veraxiv_propose_rollback", version: "1.0" as const,
        effect: "stage-proposal" as const, action_types: Object.freeze(["deploy.rollback" as const]),
        normalizer: "gcp-cloud-run/1.0" as const}),
    );
  }
  return Object.freeze(base);
}
export function toolAnnotations(profile: ToolProfile, name: string, options?: { cloudRunInvestigation?: boolean; cloudRunRollback?: boolean; awsS3Inspection?: boolean }) {
  const contract = toolContracts(profile, options).find(item => item.name === name);
  if (!contract) throw new Error("Unregistered Veraxiv tool");
  return Object.freeze({
    readOnlyHint: contract.effect === "read",
    destructiveHint: contract.effect === "managed-execution",
    // Hints cannot represent the native one-use/action/idempotency binding.
    idempotentHint: contract.effect === "read",
    openWorldHint: contract.action_types !== undefined,
  });
}

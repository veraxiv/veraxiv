/** Public discovery metadata only. Enforcement remains in the Rust gateway;
 * MCP hints and this inventory never authorize an invocation or upstream call. */
export type ToolProfile = "postgres";
type Effect = "read" | "stage-proposal" | "attach-agent-evidence" | "evaluate" | "managed-execution";
export type ToolContract = Readonly<{
  name: string;
  version: "1.0";
  effect: Effect;
  action_types?: readonly ("database.write" | "database.delete")[];
  normalizer?: "postgres-destructive-sql/1.0";
}>;
export function toolContracts(profile: ToolProfile): readonly ToolContract[] {
  if (profile !== "postgres") throw new Error("Unsupported MCP profile");
  const action_types = Object.freeze(["database.write" as const, "database.delete" as const]);
  return Object.freeze([
    Object.freeze({name: "veraxiv_propose_database", version: "1.0" as const,
      effect: "stage-proposal" as const, action_types,
      normalizer: "postgres-destructive-sql/1.0" as const}),
    Object.freeze({name: "veraxiv_get_action", version: "1.0" as const, effect: "read" as const}),
    Object.freeze({name: "veraxiv_attach_task_reference", version: "1.0" as const,
      effect: "attach-agent-evidence" as const}),
    Object.freeze({name: "veraxiv_evaluate_database",
      version: "1.0" as const, effect: "evaluate" as const, action_types}),
    Object.freeze({name: "veraxiv_execute_database",
      version: "1.0" as const, effect: "managed-execution" as const, action_types}),
    Object.freeze({name: "veraxiv_get_receipt", version: "1.0" as const, effect: "read" as const}),
  ]);
}
export function toolAnnotations(profile: ToolProfile, name: string) {
  const contract = toolContracts(profile).find(item => item.name === name);
  if (!contract) throw new Error("Unregistered Veraxiv tool");
  return Object.freeze({
    readOnlyHint: contract.effect === "read",
    destructiveHint: contract.effect === "managed-execution",
    // Hints cannot represent the native one-use/action/idempotency binding.
    idempotentHint: contract.effect === "read",
    openWorldHint: contract.action_types !== undefined,
  });
}

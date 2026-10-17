// Generated record-local predicates.
import { Invalid } from "../../runtime/typescript/canonical";
const own = (v:any,k:string) => Object.prototype.hasOwnProperty.call(v,k);
export const timestampOrders = [["created_at", "expires_at", true], ["issued_at", "expires_at", true], ["not_before", "expires_at", true], ["approved_at", "expires_at", true], ["collected_at", "expires_at", true], ["observed_at", "collected_at", false], ["started_at", "completed_at", false], ["issued_at", "admitted_at", false], ["admitted_at", "expires_at", true], ["issued_at", "not_before", false]] as const;
export function validatePredicates(name:string,v:any):void {
 if(name === "inclusion-proof") {
  if(true && !((v["leaf_index"] < v["tree_size"]))) throw new Invalid("Semantic");
 }
 if(name === "consistency-proof") {
  if(true && !((v["old_tree_size"] <= v["new_tree_size"]))) throw new Invalid("Semantic");
 }
 if(name === "reconciliation-result") {
  if((v["status"] === "VERIFIED") && !(((own(v,"after")) && ((v["desired_state_digest"] === v["observed_state_digest"]))))) throw new Invalid("Semantic");
 }
 if(name === "action-state") {
  if((v["lifecycle"] !== "EVALUATING") && !((((v["execution"] === "NOT_STARTED")) && ((v["reconciliation"] === "NOT_STARTED"))))) throw new Invalid("Semantic");
  if((v["execution"] === "CLAIMED") && !((((v["normalization_complete"] === true)) && ((v["authorization"] === "ALLOW"))))) throw new Invalid("Semantic");
  if((((v["execution"] === "NOT_STARTED")) || ((v["execution"] === "CLAIMED"))) && !((v["reconciliation"] === "NOT_STARTED"))) throw new Invalid("Semantic");
  if((v["reconciliation"] !== "NOT_STARTED") && !(((own(v,"dispatch_evidence")) || (own(v,"external_execution_evidence"))))) throw new Invalid("Semantic");
  if((v["reconciliation"] === "VERIFIED") && !((((v["execution"] === "EXECUTED")) && (Array.isArray(v["trusted_observations"]) && v["trusted_observations"].length > 0)))) throw new Invalid("Semantic");
  if((v["authorization"] === "ALLOW") && !((v["normalization_complete"] === true))) throw new Invalid("Semantic");
  if((v["receipt"] !== "NOT_ISSUED") && !(own(v,"signed_snapshot"))) throw new Invalid("Semantic");
  if((v["receipt"] === "COMMITTED") && !(((own(v,"log_inclusion")) && (own(v,"checkpoint"))))) throw new Invalid("Semantic");
 }
 if(name === "execution-record") {
  if((((v["execution_status"] === "NOT_STARTED")) || ((v["execution_status"] === "CLAIMED"))) && !((v["reconciliation_status"] === "NOT_STARTED"))) throw new Invalid("Semantic");
  if((v["reconciliation_status"] === "VERIFIED") && !((((v["execution_status"] === "EXECUTED")) && (own(v,"post_state")) && ((v["actual_capability"] === "L4"))))) throw new Invalid("Semantic");
 }
 if(name === "execution-receipt") {
  if((((v["execution_status"] === "NOT_STARTED")) || ((v["execution_status"] === "CLAIMED"))) && !((v["reconciliation_status"] === "NOT_STARTED"))) throw new Invalid("Semantic");
  if((v["reconciliation_status"] === "VERIFIED") && !((((v["execution_status"] === "EXECUTED")) && (own(v,"post_state")) && ((v["actual_capability"] === "L4"))))) throw new Invalid("Semantic");
  if((v["assurance"] === "OBSERVE_ONLY") && !((v["actual_capability"] === "L0"))) throw new Invalid("Semantic");
  if((v["assurance"] === "ADVISORY") && !((v["actual_capability"] === "L1"))) throw new Invalid("Semantic");
  if((v["assurance"] === "PRE_EXECUTION_GATE") && !((v["actual_capability"] === "L2"))) throw new Invalid("Semantic");
  if((v["assurance"] === "SDK_GATED") && !((v["actual_capability"] === "L2"))) throw new Invalid("Semantic");
  if((v["assurance"] === "MANAGED_EXECUTION") && !((v["actual_capability"] === "L3"))) throw new Invalid("Semantic");
  if((v["assurance"] === "MANAGED_EXECUTION_WITH_RECONCILIATION") && !((v["actual_capability"] === "L4"))) throw new Invalid("Semantic");
 }
}

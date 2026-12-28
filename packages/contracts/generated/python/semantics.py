# Generated record-local predicates; called after schema validation.
from ...runtime.python.contracts import fail
TIMESTAMP_ORDERS = [('created_at', 'expires_at', True), ('issued_at', 'expires_at', True), ('not_before', 'expires_at', True), ('approved_at', 'expires_at', True), ('collected_at', 'expires_at', True), ('observed_at', 'collected_at', False), ('started_at', 'completed_at', False), ('issued_at', 'admitted_at', False), ('admitted_at', 'expires_at', True), ('issued_at', 'not_before', False)]

def validate_predicates(name, v):
    if name == "inclusion-proof":
        if True and not ((v.get("leaf_index") < v.get("tree_size"))):
            fail("Semantic")
    if name == "consistency-proof":
        if True and not ((v.get("old_tree_size") <= v.get("new_tree_size"))):
            fail("Semantic")
    if name == "reconciliation-result":
        if (v.get("status") == "VERIFIED") and not ((("after" in v) and ((v.get("desired_state_digest") == v.get("observed_state_digest"))))):
            fail("Semantic")
    if name == "action-state":
        if (v.get("lifecycle") != "EVALUATING") and not ((((v.get("execution") == "NOT_STARTED")) and ((v.get("reconciliation") == "NOT_STARTED")))):
            fail("Semantic")
        if (v.get("execution") == "CLAIMED") and not ((((v.get("normalization_complete") == True)) and ((v.get("authorization") == "ALLOW")))):
            fail("Semantic")
        if (((v.get("execution") == "NOT_STARTED")) or ((v.get("execution") == "CLAIMED"))) and not ((v.get("reconciliation") == "NOT_STARTED")):
            fail("Semantic")
        if (v.get("reconciliation") != "NOT_STARTED") and not ((("dispatch_evidence" in v) or ("external_execution_evidence" in v))):
            fail("Semantic")
        if (v.get("reconciliation") == "VERIFIED") and not ((((v.get("execution") == "EXECUTED")) and (bool(v.get("trusted_observations"))))):
            fail("Semantic")
        if (v.get("authorization") == "ALLOW") and not ((v.get("normalization_complete") == True)):
            fail("Semantic")
        if (v.get("receipt") != "NOT_ISSUED") and not ("signed_snapshot" in v):
            fail("Semantic")
        if (v.get("receipt") == "COMMITTED") and not ((("log_inclusion" in v) and ("checkpoint" in v))):
            fail("Semantic")
    if name == "execution-record":
        if (((v.get("execution_status") == "NOT_STARTED")) or ((v.get("execution_status") == "CLAIMED"))) and not ((v.get("reconciliation_status") == "NOT_STARTED")):
            fail("Semantic")
        if (v.get("reconciliation_status") == "VERIFIED") and not ((((v.get("execution_status") == "EXECUTED")) and ("post_state" in v) and ((v.get("actual_capability") == "L4")))):
            fail("Semantic")
    if name == "execution-receipt":
        if (((v.get("execution_status") == "NOT_STARTED")) or ((v.get("execution_status") == "CLAIMED"))) and not ((v.get("reconciliation_status") == "NOT_STARTED")):
            fail("Semantic")
        if (v.get("reconciliation_status") == "VERIFIED") and not ((((v.get("execution_status") == "EXECUTED")) and ("post_state" in v) and ((v.get("actual_capability") == "L4")))):
            fail("Semantic")
        if (v.get("assurance") == "OBSERVE_ONLY") and not ((v.get("actual_capability") == "L0")):
            fail("Semantic")
        if (v.get("assurance") == "ADVISORY") and not ((v.get("actual_capability") == "L1")):
            fail("Semantic")
        if (v.get("assurance") == "PRE_EXECUTION_GATE") and not ((v.get("actual_capability") == "L2")):
            fail("Semantic")
        if (v.get("assurance") == "SDK_GATED") and not ((v.get("actual_capability") == "L2")):
            fail("Semantic")
        if (v.get("assurance") == "MANAGED_EXECUTION") and not ((v.get("actual_capability") == "L3")):
            fail("Semantic")
        if (v.get("assurance") == "MANAGED_EXECUTION_WITH_RECONCILIATION") and not ((v.get("actual_capability") == "L4")):
            fail("Semantic")

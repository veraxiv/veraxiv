package veraxiv

import rego.v1

approval_cleared if { input.approval.required == false }
approval_cleared if { input.approval.satisfied == true }

default decision := {"outcome": "ERROR_FAIL_CLOSED", "reason_codes": ["POLICY_INVALID"], "matched_rules": ["default_fail_closed"], "required_obligations": []}

decision := {"outcome": "ERROR_FAIL_CLOSED", "reason_codes": ["POLICY_INVALID"], "matched_rules": ["invalid_input"], "required_obligations": []} if {
	input.valid != true
}

decision := {"outcome": "DENY", "reason_codes": ["DELEGATION_SCOPE_VIOLATION"], "matched_rules": ["scope_denied"], "required_obligations": []} if {
	input.valid == true
	input.scope.allowed == false
}

decision := {"outcome": "ERROR_FAIL_CLOSED", "reason_codes": ["SIGNAL_UNAVAILABLE"], "matched_rules": ["mandatory_signal_unavailable"], "required_obligations": []} if {
	input.valid == true
	input.scope.allowed == true
	input.signals.mandatory_available == false
}

decision := {"outcome": "REQUIRE_VERIFICATION", "reason_codes": ["EVIDENCE_MISSING"], "matched_rules": ["evidence_required"], "required_obligations": []} if {
	input.valid == true
	input.scope.allowed == true
	input.signals.mandatory_available == true
	input.evidence.ready == false
}

decision := {"outcome": "DENY", "reason_codes": ["APPROVAL_DENIED"], "matched_rules": ["approval_denied"], "required_obligations": []} if {
	input.valid == true
	input.scope.allowed == true
	input.signals.mandatory_available == true
	input.evidence.ready == true
	input.approval.denied == true
}

decision := {"outcome": "REQUIRE_APPROVAL", "reason_codes": ["APPROVAL_REQUIRED"], "matched_rules": ["approval_required"], "required_obligations": []} if {
	input.valid == true
	input.scope.allowed == true
	input.signals.mandatory_available == true
	input.evidence.ready == true
	input.approval.denied == false
	input.approval.required == true
	input.approval.satisfied == false
}

decision := {"outcome": "DEFER", "reason_codes": ["SIGNAL_REQUIRED"], "matched_rules": ["pending_fact"], "required_obligations": []} if {
	input.valid == true
	input.scope.allowed == true
	input.signals.mandatory_available == true
	input.evidence.ready == true
	input.approval.denied == false
	approval_cleared
	input.pending == true
}

decision := {"outcome": "ALLOW", "reason_codes": [], "matched_rules": ["all_mandatory_checks_passed"], "required_obligations": []} if {
	input.valid == true
	input.scope.allowed == true
	input.signals.mandatory_available == true
	input.evidence.ready == true
	input.approval.denied == false
	approval_cleared
	input.pending == false
}

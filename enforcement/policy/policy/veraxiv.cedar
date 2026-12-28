@veraxiv_outcome("ERROR_FAIL_CLOSED")
@veraxiv_reason("POLICY_INVALID")
@veraxiv_rule("invalid_input")
forbid(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == false };

@veraxiv_outcome("DENY")
@veraxiv_reason("DELEGATION_SCOPE_VIOLATION")
@veraxiv_rule("scope_denied")
forbid(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true && context.scope_allowed == false };

@veraxiv_outcome("ERROR_FAIL_CLOSED")
@veraxiv_reason("SIGNAL_UNAVAILABLE")
@veraxiv_rule("mandatory_signal_unavailable")
forbid(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true && context.scope_allowed == true && context.signals_available == false };

@veraxiv_outcome("REQUIRE_VERIFICATION")
@veraxiv_reason("EVIDENCE_MISSING")
@veraxiv_rule("evidence_required")
forbid(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true && context.scope_allowed == true && context.signals_available == true && context.evidence_ready == false };

@veraxiv_outcome("DENY")
@veraxiv_reason("APPROVAL_DENIED")
@veraxiv_rule("approval_denied")
forbid(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true && context.scope_allowed == true && context.signals_available == true && context.evidence_ready == true && context.approval_denied == true };

@veraxiv_outcome("REQUIRE_APPROVAL")
@veraxiv_reason("APPROVAL_REQUIRED")
@veraxiv_rule("approval_required")
forbid(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true && context.scope_allowed == true && context.signals_available == true && context.evidence_ready == true && context.approval_denied == false && context.approval_required == true && context.approval_satisfied == false };

@veraxiv_outcome("DEFER")
@veraxiv_reason("SIGNAL_REQUIRED")
@veraxiv_rule("pending_fact")
forbid(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true && context.scope_allowed == true && context.signals_available == true && context.evidence_ready == true && context.approval_denied == false && (context.approval_required == false || context.approval_satisfied == true) && context.pending == true };

@veraxiv_outcome("ALLOW")
@veraxiv_reason("")
@veraxiv_rule("all_mandatory_checks_passed")
permit(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true && context.scope_allowed == true && context.signals_available == true && context.evidence_ready == true && context.approval_denied == false && (context.approval_required == false || context.approval_satisfied == true) && context.pending == false };

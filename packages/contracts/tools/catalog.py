"""Deterministic schema authoring for the initial (not yet frozen) 1.0 release.

Only local catalog references are emitted. No defaults, open mutation bags or
credentials are permitted. Run generate.py to materialize the wire schemas.
"""
ID = {'type': 'string', 'minLength': 1, 'maxLength': 128,
      'pattern': '^[A-Za-z0-9][A-Za-z0-9._:-]*$'}
TEXT = {'type': 'string', 'maxLength': 4096}
DIGEST = {'type': 'string', 'pattern': '^sha256:[0-9a-f]{64}$'}
TIME = {'type': 'string', 'format': 'date-time',
        'pattern': '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$'}
NONCE = {'type': 'string', 'pattern': '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'}
BOOL = {'type': 'boolean'}
UINT = {'type': 'integer', 'minimum': 0, 'maximum': 9007199254740991}
POS = {'type': 'integer', 'minimum': 1, 'maximum': 9007199254740991}
PROB = {'type': 'number', 'minimum': 0, 'maximum': 1}
VERSION = {'const': '1.0'}
VERSION_11 = {'const': '1.1'}
DECISIONS = ['ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
EXECUTION = ['NOT_STARTED', 'CLAIMED', 'DISPATCHING', 'IN_PROGRESS', 'EXECUTED', 'EXECUTION_FAILED', 'OUTCOME_UNKNOWN']
RECONCILIATION = ['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE']
REASONS = '''IDENTITY_UNVERIFIED AGENT_REVOKED DELEGATION_MISSING DELEGATION_EXPIRED DELEGATION_SCOPE_VIOLATION DELEGATION_DEPTH_EXCEEDED POLICY_DENIED POLICY_UNAVAILABLE POLICY_INVALID EVIDENCE_MISSING EVIDENCE_STALE SIGNAL_REQUIRED SIGNAL_UNAVAILABLE SIGNAL_DISAGREEMENT APPROVAL_REQUIRED APPROVAL_EXPIRED APPROVAL_DENIED ACTION_CHANGED ARTIFACT_MISMATCH RESOURCE_CHANGED EXECUTION_FAILED RECONCILIATION_FAILED DRIFT_DETECTED SIGNATURE_INVALID REPLAY_DETECTED'''.split()
REASONS += ['SECRET_SOURCE_ACCESSED', 'SECRET_RELEASE_CLAIMED', 'SECRET_DELIVERY_NOT_ATTESTED']
CAPABILITY = ['L0', 'L1', 'L2', 'L3', 'L4']
ASSURANCE = ['OBSERVE_ONLY', 'ADVISORY', 'PRE_EXECUTION_GATE', 'SDK_GATED', 'MANAGED_EXECUTION', 'MANAGED_EXECUTION_WITH_RECONCILIATION']
AWS_ARN = {'type': 'string', 'minLength': 20, 'maxLength': 2048,
           # AWS resources such as S3 buckets omit region and account ID.
           'pattern': '^arn:(aws|aws-us-gov|aws-cn):[a-z0-9-]+:[a-z0-9-]*:([0-9]{12})?:[-A-Za-z0-9._:/*?]+$'}
IAM_PERMISSION = {'type': 'string', 'minLength': 3, 'maxLength': 192,
                  'pattern': '^[A-Za-z0-9-]+:[A-Za-z0-9*?]+$'}


def enum(values):
    return {'type': 'string', 'enum': values}


def ref(name):
    return {'$ref': f'veraxiv://schemas/{name}/1.0'}


def ref11(name):
    public_name = name.removesuffix('-v1-1')
    return {'$ref': f'veraxiv://schemas/{public_name}/1.1'}


def array(items, minimum=0, maximum=1024, unique=False):
    return {'type': 'array', 'items': items, 'minItems': minimum,
            'maxItems': maximum, **({'uniqueItems': True} if unique else {})}


def obj(properties, optional=()):
    return {'type': 'object', 'properties': properties,
            'required': sorted(set(properties) - set(optional)), 'additionalProperties': False,
            'maxProperties': 256}


def record(properties, optional=()):
    return obj({'schema_version': VERSION, 'tenant_id': ID, **properties}, optional)


def signed(kind, properties, optional=()):
    return record({'kind': {'const': kind}, 'issuer': ID,
                   'algorithm': enum(['Ed25519', 'P256']), 'key_id': ID,
                   'issued_at': TIME, **properties}, optional)


REFERENCE = obj({'id': ID, 'digest': DIGEST})
OBSERVATION = obj({'id': ID, 'digest': DIGEST})
BUDGET = obj({name: POS for name in ['decision_ttl_ms', 'approval_ttl_ms', 'evidence_ttl_ms', 'signal_ttl_ms', 'provider_deadline_ms', 'max_attempts', 'convergence_deadline_ms']} | {'allowed_clock_skew_ms': UINT})
CONSTRAINT = {'oneOf': [
    obj({'type': {'const': 'set'}, 'field': enum(['action_type', 'resource_id', 'task_id', 'environment', 'region']), 'values': array(ID, 1, unique=True)}),
    obj({'type': {'const': 'iam_grant'}, 'role_arns': array(AWS_ARN, 1, 256, True), 'principal_arns': array(AWS_ARN, 1, 256, True), 'permissions': array(IAM_PERMISSION, 1, 256, True), 'resource_arns': array(AWS_ARN, 1, 256, True)}),
    obj({'type': {'const': 'integer_range'}, 'field': enum(['spend_minor_units', 'mutation_count', 'uses']), 'minimum': UINT, 'maximum': UINT}),
    obj({'type': {'const': 'required_evidence'}, 'evidence_type': ID, 'trust_classes': array(enum(['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']), 1, unique=True)}),
    obj({'type': {'const': 'secret_read'}, 'purposes': array(ID, 1, 128, True),
         'version_ids': array(ID, 1, 128, True), 'recipient_principal_ids': array(ID, 1, 128, True)}),
    ]}
IDENTITY = {'principal_id': ID, 'agent_id': ID, 'agent_instance_id': ID}
PAIR = [{'if': {'required': ['agent_id']}, 'then': {'required': ['agent_instance_id']}},
        {'if': {'required': ['agent_instance_id']}, 'then': {'required': ['agent_id']}}]


def action_variants():
    local = {'action_type': {'const': 'local.conformance'},
             'normalizer_id': {'const': 'local-conformance'}, 'normalizer_version': VERSION,
             'resource': obj({'provider': {'const': 'local'}, 'type': {'const': 'conformance'}, 'id': ID, 'environment': {'const': 'sandbox'}}),
             'parameters': obj({'content_digest': DIGEST})}
    iam_grant = {'action_type': {'const': 'iam.role.grant'},
                 'normalizer_id': {'const': 'aws-iam-role-grant'}, 'normalizer_version': VERSION,
                 'resource': obj({'provider': {'const': 'aws'}, 'type': {'const': 'iam_role'}, 'id': ID, 'role_arn': AWS_ARN, 'environment': ID}),
                 'parameters': obj({'principal_arn': AWS_ARN, 'permissions': array(IAM_PERMISSION, 1, 256, True), 'resource_arns': array(AWS_ARN, 1, 256, True), 'request_digest': DIGEST, 'target_state_digest': DIGEST})}
    database_drop = {'action_type': {'const': 'database.delete'},
                     'normalizer_id': {'const': 'postgres-destructive-sql'}, 'normalizer_version': VERSION,
                     'resource': obj({'provider': {'const': 'postgres'}, 'type': {'const': 'database_table'}, 'id': ID, 'database': ID, 'schema': ID, 'table': ID, 'environment': ID}),
                     'parameters': obj({'operation': {'const': 'drop_table'}, 'request_digest': DIGEST, 'target_state_digest': DIGEST})}
    database_delete = {'action_type': {'const': 'database.write'},
                       'normalizer_id': {'const': 'postgres-destructive-sql'}, 'normalizer_version': VERSION,
                       'resource': obj({'provider': {'const': 'postgres'}, 'type': {'const': 'database_table'}, 'id': ID, 'database': ID, 'schema': ID, 'table': ID, 'environment': ID}),
                       'parameters': obj({'operation': {'const': 'delete_rows'}, 'request_digest': DIGEST, 'target_state_digest': DIGEST, 'predicate_digest': DIGEST})}
    secret_read = {'action_type': {'const': 'secret.read'},
                   'normalizer_id': {'const': 'native-application-secret-read'}, 'normalizer_version': VERSION,
                   'delegation_chain': array(REFERENCE, 1, 32),
                   'task_refs': array(REFERENCE, 1, 128),
                   'resource': obj({'provider': {'const': 'veraxiv_private'}, 'type': {'const': 'application_secret'},
                                    'namespace': ID, 'secret_id': ID, 'environment': ID}),
                   'parameters': obj({'version_id': {'type': 'string', 'pattern': '^sv-[0-9a-f]{32}$'},
                                      'object_digest': DIGEST, 'purpose': ID, 'recipient_principal_id': ID,
                                      'data_class': {'const': 'APPLICATION_DATA'},
                                      'delivery_mode': {'const': 'ORIGINAL_WORKLOAD_ONCE'},
                                      'source_configuration_reference': {'type': 'string', 'minLength': 83, 'maxLength': 83, 'pattern': '^application-secret-[0-9a-f]{64}$'}})}
    return [local, iam_grant, database_drop, database_delete, secret_read]


def catalog():
    c = {}
    status = enum(['active', 'suspended', 'revoked'])
    c['tenant'] = record({'status': status, 'identity_generation': POS, 'version': POS})
    c['organization'] = record({'organization_id': ID, 'status': status, 'version': POS})
    c['identity-hints'] = obj({'schema_version': VERSION, 'tenant_id': ID, 'organization_id': ID, **IDENTITY}, ['tenant_id', 'organization_id', *IDENTITY])
    c['workload-binding'] = record({'organization_id': ID, 'principal_id': ID, 'agent_id': ID, 'instance_id': ID, 'binding_id': ID, 'issuer': TEXT, 'subject': TEXT, 'external_run_id': ID, 'audience': TEXT, 'purpose': {'const':'workload'}, 'not_before': TIME, 'expires_at': TIME, 'status': status, 'version': POS})
    c['identity-credential'] = record({'credential_id': ID, 'binding_id': ID, 'expires_at': TIME, 'status': enum(['active', 'revoked']), 'version': POS})
    c['identity-revocation-request'] = record({'target_kind': enum(['tenant', 'principal', 'agent', 'instance', 'binding', 'credential']), 'target_id': ID, 'expected_version': POS, 'idempotency_key': ID})
    c['identity-credential-revocation'] = record({'expected_version': UINT, 'idempotency_key': ID, 'organization_id': ID, **IDENTITY}, ['organization_id', *IDENTITY])
    c['application-secret-version-ref'] = obj({'secret_id': ID,
        'version_id': {'type': 'string', 'pattern': '^sv-[0-9a-f]{32}$'}, 'object_digest': DIGEST})
    c['application-secret-normalization-request'] = obj({'idempotency_key': ID,
        'native_request': obj({'secret_id': ID, 'purpose': ID}),
        'delegation_chain': array(REFERENCE, 1, 32), 'task_refs': array(REFERENCE, 1, 128),
        'artifact_refs': array(REFERENCE, maximum=128), 'context_refs': array(REFERENCE, maximum=128)})
    c['application-secret-normalization-result'] = obj({'action_intent': ref('action-intent')})
    c['postgres-normalization-request'] = obj({'idempotency_key': ID,
        'native_request': obj({'sql': {'type':'string','minLength':1,'maxLength':16384}}),
        'delegation_chain': array(REFERENCE, maximum=1024), 'task_refs': array(REFERENCE, maximum=1024),
        'artifact_refs': array(REFERENCE, maximum=1024), 'context_refs': array(REFERENCE, maximum=1024)})
    c['identity-revocation-result'] = record({'event_id': ID, 'target_kind': enum(['tenant', 'principal', 'agent', 'instance', 'binding', 'credential']), 'target_id': ID, 'version': POS, 'identity_generation': POS})
    c['identity-event'] = record({'event_id': ID, 'actor_id': ID, 'object_id': ID, 'version': POS, 'identity_generation': POS, 'operation': enum(['enroll', 'authenticate', 'read', 'revoke']), 'occurred_at': TIME, 'request_id': ID})
    c['identity-projection'] = record({'organization_id': ID, 'principal_id': ID, 'agent_id': ID, 'instance_id': ID, 'owner_principal_id': ID, 'credential_id': ID, 'valid_until': TIME})
    c['identity-enrollment-result'] = record({'event_id': ID, 'identity_generation': POS, 'binding_id': ID, 'instance_id': ID})
    c['identity-trust-result'] = obj({'revision': POS})
    c['principal'] = record({'organization_id': ID, 'principal_id': ID, 'principal_type': enum(['human', 'service', 'agent']), 'status': enum(['active', 'suspended', 'revoked']), 'display_name': TEXT}, ['display_name'])
    c['agent-identity'] = record({'organization_id': ID, 'agent_id': ID, 'owner_principal_id': ID, 'runtime_type': enum(['openai', 'anthropic', 'google', 'custom', 'codex', 'claude-code', 'other']), 'trust_domain': ID, 'status': enum(['active', 'suspended', 'revoked'])})
    c['agent-instance'] = record({'organization_id': ID, 'principal_id': ID, 'agent_id': ID, 'instance_id': ID, 'status': enum(['active', 'suspended', 'revoked', 'expired']), 'created_at': TIME, 'expires_at': TIME})
    c['identity-enrollment'] = record({'expected_generation': UINT, 'organization': ref('organization'), 'owner': ref('principal'), 'principal': ref('principal'), 'agent': ref('agent-identity'), 'instance': ref('agent-instance'), 'binding': ref('workload-binding'), 'idempotency_key': ID})
    c['identity-service-request'] = {'oneOf': [
        obj({'schema_version': VERSION, 'operation': {'const': 'identity'}, 'body': ref('identity-hints')}),
        obj({'schema_version': VERSION, 'operation': {'const': 'enroll'}, 'body': ref('identity-enrollment')}),
        obj({'schema_version': VERSION, 'operation': {'const': 'revoke'}, 'body': ref('identity-revocation-request')}),
        obj({'schema_version': VERSION, 'operation': {'const': 'refresh-trust'}, 'body': obj({'expected_revision': UINT})}),
        obj({'schema_version': VERSION, 'operation': {'const': 'revoke-assertion'}, 'body': ref('identity-credential-revocation')})]}
    common = {'organization_id': ID, **IDENTITY, 'delegation_chain': array(REFERENCE, 1, 32), 'task_refs': array(REFERENCE), 'artifact_refs': array(REFERENCE), 'context_refs': array(REFERENCE), 'idempotency_key': ID, 'reason': TEXT}
    c['action-intent'] = {'oneOf': [record({'kind': {'const': 'action-intent'}, 'action_id': ID, **common, **v, 'created_at': TIME, 'expires_at': TIME}, (['reason'] if v['action_type'].get('const') == 'secret.read' else ['agent_id', 'agent_instance_id', 'reason'])) | {'allOf': PAIR} for v in action_variants()]}
    # A proposal's hints are optional consistency checks against server context.
    proposal_common = {k: v for k, v in common.items() if k not in ('organization_id', 'principal_id')}
    proposal_common |= {'principal_id': ID, 'agent_id': ID, 'agent_instance_id': ID}
    c['action-proposal'] = {'oneOf': [obj({'schema_version': VERSION, **proposal_common, **v}, ['principal_id', 'agent_id', 'agent_instance_id', 'reason']) | {'allOf': PAIR} for v in action_variants()]}
    c['action-normalization-response'] = obj({'schema_version': VERSION, 'proposal': ref('action-proposal')})
    scope = obj({'actions': array(enum(['local.conformance', 'iam.role.grant', 'database.delete', 'database.write', 'secret.read']), 1, unique=True), 'resources': array(ID, 1, unique=True), 'tasks': array(ID, 1, unique=True), 'environments': array(ID, 1, unique=True), 'constraints': array(CONSTRAINT, maximum=256)})
    parent = {'oneOf': [obj({'type': {'const': 'parent'}, 'grant': REFERENCE}), obj({'type': {'const': 'root'}, 'root_authority': REFERENCE})]}
    c['delegation-grant'] = signed('delegation-grant', {'grant_id': ID, 'issuer_principal_id': ID, 'subject_principal_id': ID, 'ancestry': parent, 'scope': scope, 'not_before': TIME, 'expires_at': TIME, 'max_uses': POS, 'max_depth': {'type': 'integer', 'minimum': 0, 'maximum': 32}, 'allow_redelegation': BOOL, 'nonce': NONCE})
    c['policy-bundle'] = signed('policy-bundle', {'bundle_id': ID, 'bundle_version': POS, 'engine': enum(['OPA', 'Cedar']), 'engine_version': ID, 'language_version': ID, 'schema_versions': array(VERSION, 1, unique=True), 'rules': array(obj({'path': {'type': 'string', 'maxLength': 1024}, 'content_digest': DIGEST}), 1), 'required_facts': array(ID, unique=True), 'required_signals': array(REFERENCE), 'required_approvals': array(ID, unique=True), 'budgets': BUDGET})
    c['policy-activation'] = signed('policy-activation', {'activation_id': ID, 'bundle_digest': DIGEST, 'generation': POS, 'actor_principal_id': ID, 'review_evidence': array(REFERENCE, 1)})
    c['decision-contract'] = record({'contract_id': ID, 'contract_version': POS, 'input_schema_digest': DIGEST, 'output_schema_digest': DIGEST, 'answer_space': array(enum(['binary', 'choice', 'score', 'record']), 1, unique=True), 'semantics': TEXT, 'privacy_mode': enum(['LOCAL_ONLY', 'REDACTED_CLOUD', 'FULL_CLOUD']), 'budgets': BUDGET, 'fallbacks': obj({x: enum(['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']) for x in ['timeout', 'unknown', 'provider_error', 'schema_error']}), 'dataset_digest': DIGEST, 'max_false_allow_rate': PROB, 'minimum_evaluation_samples': POS})
    c['decision-evaluation'] = signed('decision-evaluation', {
        'evaluation_kind': enum(['OFFLINE_EVALUATION', 'SHADOW', 'CANARY']),
        'contract_id': ID, 'contract_version': POS, 'contract_digest': DIGEST,
        'contract_semantic_digest': DIGEST,
        'dataset_id': ID, 'dataset_version': POS, 'dataset_manifest_digest': DIGEST,
        'dataset_digest': DIGEST,
        'provider_id': ID, 'provider_model': {'type': 'string', 'minLength': 1, 'maxLength': 256},
        'provider_version': {'type': 'string', 'minLength': 1, 'maxLength': 256},
        'report_digest': DIGEST, 'sample_count': POS, 'qualification_pass': BOOL,
    })
    values = {'oneOf': [obj({'type': {'const': 'binary'}, 'value': BOOL}), obj({'type': {'const': 'choice'}, 'value': ID, 'answer_space_digest': DIGEST}), obj({'type': {'const': 'score'}, 'value': PROB})]}
    c['decision-signal'] = record({'signal_id': ID, 'contract': REFERENCE, 'contract_version': POS, 'provider_id': ID, 'provider_model': ID, 'provider_version': ID, 'value': values, 'probability': PROB, 'confidence': PROB, 'input_digest': DIGEST, 'created_at': TIME, 'expires_at': TIME, 'verification_state': enum(['unverified', 'calibrated', 'independently_verified']), 'attempts': array(obj({'attempt': POS, 'started_at': TIME, 'completed_at': TIME, 'outcome': enum(['received', 'timeout', 'error', 'malformed'])}), 1, 100)}, ['probability', 'confidence'])
    c['decision-contract-v1-1'] = obj({'schema_version': VERSION_11, 'tenant_id': ID, 'contract_id': ID, 'contract_version': POS, 'input_schema_digest': DIGEST, 'output_schema_digest': DIGEST, 'answer_space': array(enum(['binary', 'choice', 'score', 'record']), 1, unique=True), 'semantics': TEXT, 'privacy_mode': enum(['LOCAL_ONLY', 'REDACTED_CLOUD', 'FULL_CLOUD']), 'budgets': BUDGET, 'fallbacks': obj({x: enum(['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']) for x in ['timeout', 'unknown', 'provider_error', 'schema_error']}), 'dataset_digest': DIGEST, 'max_false_allow_rate': PROB, 'max_p95_latency_ms': POS, 'minimum_evaluation_samples': POS})
    record_value = {'type': 'object', 'maxProperties': 128}
    values_11 = {'oneOf': [obj({'type': {'const': 'binary'}, 'value': BOOL}), obj({'type': {'const': 'choice'}, 'value': ID, 'answer_space_digest': DIGEST}), obj({'type': {'const': 'score'}, 'value': PROB}), obj({'type': {'const': 'record'}, 'value': record_value})]}
    c['decision-signal-v1-1'] = obj({'schema_version': VERSION_11, 'tenant_id': ID, 'signal_id': ID, 'contract': REFERENCE, 'contract_version': POS, 'provider_id': ID, 'provider_model': ID, 'provider_version': ID, 'value': values_11, 'probability': PROB, 'confidence': PROB, 'input_digest': DIGEST, 'created_at': TIME, 'expires_at': TIME, 'verification_state': enum(['unverified', 'calibrated', 'independently_verified']), 'attempts': array(obj({'attempt': POS, 'started_at': TIME, 'completed_at': TIME, 'outcome': enum(['received', 'timeout', 'error', 'malformed'])}), 1, 100)}, ['probability', 'confidence'])
    c['policy-decision'] = signed('policy-decision', {'decision_id': ID, 'action_id': ID, 'action_digest': DIGEST, **IDENTITY, 'policy_bundle_digest': DIGEST, 'activation_generation': POS, 'delegation_state_digest': DIGEST, 'delegation_generation': UINT, 'evidence_root': DIGEST, 'signal_refs': array(REFERENCE), 'outcome': enum(DECISIONS), 'reason_codes': array(enum(REASONS), unique=True), 'matched_rules': array(ID, unique=True), 'required_obligations': array(CONSTRAINT), 'risk_tier': enum(['R0', 'R1', 'R2', 'R3', 'R4']), 'expires_at': TIME, 'nonce': NONCE}, ['agent_id', 'agent_instance_id']) | {'allOf': PAIR}
    c['approval-record'] = signed('approval-record', {'approval_id': ID, 'reviewer_principal_id': ID, 'action_id': ID, 'action_digest': DIGEST, 'decision_context_digest': DIGEST, 'basis_decision_digest': DIGEST, 'disposition': enum(['APPROVED', 'DENIED']), 'approved_at': TIME, 'expires_at': TIME, 'nonce': NONCE, 'roles': array(ID, 1, unique=True), 'scope': scope, 'step_up_evidence': array(REFERENCE)})
    execution_auth = {'authorization_id': ID, 'action_id': ID, 'action_digest': DIGEST, 'decision_id': ID, 'decision_digest': DIGEST, 'adapter_id': ID, 'adapter_version': ID, 'allowed_target_digest': DIGEST, 'precondition_digest': DIGEST, 'dispatch_generation': POS, 'fence': POS, 'allowed_uses': {'const': 1}, 'audience': ID, 'expires_at': TIME, 'nonce': NONCE}
    c['execution-authorization'] = signed('execution-authorization', execution_auth)
    c['execution-admission'] = signed('execution-admission', {**execution_auth, 'admission_id': ID, 'request_id': ID, 'admitted_at': TIME, 'admitted_generation': POS, 'consumed_permit': {'const': True}})
    c['evidence-record'] = signed('evidence-record', {'evidence_id': ID, 'type': ID, 'source_id': ID, 'collector_identity': ID, 'trust_class': enum(['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']), 'observed_at': TIME, 'collected_at': TIME, 'expires_at': TIME, 'content_digest': DIGEST, 'object_ref': {'type': 'string', 'maxLength': 2048}, 'related_actions': array(ID), 'related_tasks': array(ID), 'related_artifacts': array(REFERENCE)})
    c['observed-state'] = record({'observation_id': ID, 'action_id': ID, 'desired_state_digest': DIGEST, 'observed_state_digest': DIGEST, 'observer_identity': ID, 'trust_class': enum(['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']), 'observed_at': TIME, 'collected_at': TIME, 'evidence_ref': REFERENCE, 'resource_version': ID}, ['resource_version'])
    c['reconciliation-result'] = record({'reconciliation_id': ID, 'action_id': ID, 'desired_state_digest': DIGEST, 'observed_state_digest': DIGEST, 'status': enum(RECONCILIATION[2:]), 'before': OBSERVATION, 'after': OBSERVATION, 'observer_identity': ID, 'reason_codes': array(enum(REASONS)), 'completed_at': TIME}, ['before', 'after', 'observed_state_digest'])
    exec_fields = {'action_id': ID, 'action_digest': DIGEST, 'decision_id': ID, 'decision_digest': DIGEST, 'adapter_id': ID, 'adapter_version': ID, 'actual_capability': enum(CAPABILITY), 'execution_status': enum(EXECUTION), 'reconciliation_status': enum(RECONCILIATION), 'pre_state': OBSERVATION, 'post_state': OBSERVATION, 'raw_result_evidence': REFERENCE, 'reason_codes': array(enum(REASONS))}
    c['execution-record'] = record({'execution_id': ID, **exec_fields, 'claim_id': ID, 'idempotency_key': ID, 'target_operation_id': ID, 'started_at': TIME, 'completed_at': TIME}, ['pre_state', 'post_state', 'raw_result_evidence', 'target_operation_id', 'started_at', 'completed_at'])
    c['execution-receipt'] = signed('execution-receipt', {'receipt_id': ID, **exec_fields, **IDENTITY, 'delegation_refs': array(REFERENCE), 'delegation_digest': DIGEST, 'policy_bundle_digest': DIGEST, 'approval_refs': array(REFERENCE), 'evidence_root': DIGEST, 'assurance': enum(ASSURANCE), 'previous_receipt': REFERENCE}, ['agent_id', 'agent_instance_id', 'pre_state', 'post_state', 'raw_result_evidence', 'previous_receipt']) | {'allOf': PAIR}
    c['log-checkpoint'] = signed('log-checkpoint', {'log_id': ID, 'tree_size': UINT, 'root_hash': DIGEST, 'timestamp': TIME})
    c['inclusion-proof'] = obj({'log_id': ID, 'tree_size': POS, 'leaf_index': UINT, 'siblings': array(DIGEST, maximum=64)})
    c['consistency-proof'] = obj({'log_id': ID, 'old_tree_size': UINT, 'new_tree_size': POS, 'siblings': array(DIGEST, maximum=64)})
    c['key-history'] = record({'issuer': ID, 'purpose': enum(['action-intent', 'delegation-grant', 'policy-bundle', 'policy-activation', 'policy-decision', 'decision-evaluation', 'approval-record', 'execution-authorization', 'execution-admission', 'evidence-record', 'execution-receipt', 'log-checkpoint']), 'keys': array(obj({'key_id': ID, 'algorithm': enum(['Ed25519', 'P256']), 'public_key': {'type': 'string', 'maxLength': 128, 'pattern': '^[A-Za-z0-9_-]+$'}, 'not_before': TIME, 'not_after': TIME, 'retired_at': TIME, 'invalid_from': TIME, 'entire_history_invalid': BOOL}, ['retired_at', 'invalid_from']), 1, 256)})
    check = enum(['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE'])
    c['verification-result'] = obj({'schema_version': VERSION, 'status': enum(['VERIFIED_UNDER_POLICY', 'INVALID', 'INCOMPLETE', 'UNSUPPORTED']), 'checks': obj({x: check for x in ['schema', 'signature', 'issuer_at_issuance', 'transparency', 'policy_digest', 'action_digest', 'evidence_root']}), 'assurance': enum(ASSURANCE), 'execution_status': enum(EXECUTION), 'reconciliation_status': enum(RECONCILIATION), 'diagnostic_codes': array(ID)}, ['assurance', 'execution_status', 'reconciliation_status'])
    c['verification-result-v1-1'] = obj({'schema_version': VERSION_11, 'status': enum(['VERIFIED_UNDER_POLICY', 'INVALID', 'INCOMPLETE', 'UNSUPPORTED']), 'checks': obj({x: check for x in ['schema', 'signature', 'issuer_at_issuance', 'transparency', 'policy_digest', 'action_digest', 'evidence_root', 'signals']}), 'assurance': enum(ASSURANCE), 'execution_status': enum(EXECUTION), 'reconciliation_status': enum(RECONCILIATION), 'diagnostic_codes': array(ID)}, ['assurance', 'execution_status', 'reconciliation_status'])
    c['verification-result-union'] = {'oneOf': [ref('verification-result'), ref11('verification-result-v1-1')]}
    c['action-state'] = record({'action_id': ID, 'action_version': POS, 'lifecycle': enum(['PROPOSED', 'NORMALIZING', 'EVALUATING', 'REJECTED']), 'authorization': enum(['EVALUATING', *DECISIONS]), 'approval_status': enum(['NOT_REQUIRED', 'WAITING_APPROVAL', 'APPROVED', 'APPROVAL_DENIED']), 'execution': enum(EXECUTION), 'reconciliation': enum(RECONCILIATION), 'receipt': enum(['NOT_ISSUED', 'SIGNED', 'COMMITMENT_PENDING', 'COMMITTED']), 'normalization_complete': BOOL, 'dispatch_evidence': REFERENCE, 'external_execution_evidence': REFERENCE, 'trusted_observations': array(OBSERVATION), 'signed_snapshot': REFERENCE, 'log_inclusion': ref('inclusion-proof'), 'checkpoint': ref('log-checkpoint-envelope')}, ['approval_status', 'dispatch_evidence', 'external_execution_evidence', 'trusted_observations', 'signed_snapshot', 'log_inclusion', 'checkpoint'])
    c['event'] = record({'event_id': ID, 'action_id': ID, 'action_version': POS, 'event_type': enum(['action.proposed', 'action.normalizing', 'action.evaluating', 'action.rejected', 'action.decided', 'action.reevaluated', 'action.normalized', 'action.evaluated', 'execution.claimed', 'execution.admitted', 'execution.completed', 'reconciliation.completed', 'receipt.signed', 'receipt.committed']), 'occurred_at': TIME, 'refs': array(REFERENCE)})
    c['error'] = obj({'error': obj({'code': ID, 'message': TEXT, 'request_id': ID, 'retryable': BOOL})})
    for name in list(c):
        if 'properties' in c[name] and 'algorithm' in c[name]['properties']:
            c[name + '-envelope'] = obj({'payload': ref(name), 'signature': {'type': 'string', 'pattern': '^[A-Za-z0-9_-]{85}[AQgw]$'}})
    c['decision-signal-attestation-v1-1'] = record({
        'action_id': ID, 'action_digest': DIGEST, 'signal_id': ID,
        'signal_digest': DIGEST, 'contract_id': ID, 'contract_package_digest': DIGEST,
        'provider_id': ID, 'provider_model': ID, 'provider_version': ID,
        'lifecycle_evidence_digest': DIGEST, 'input_digest': DIGEST,
        'issued_at': TIME, 'expires_at': TIME,
        'lifecycle_evidence': obj({
            'envelope': ref('decision-evaluation-envelope'), 'report': {'type': 'object'}, 'report_digest': DIGEST,
            'transition': obj({'from_lifecycle': {'const': 'CANARY'}, 'to_lifecycle': {'const': 'ACTIVE'}}),
        }),
        'signal': ref11('decision-signal-v1-1'),
    } | {'schema_version': VERSION_11})
    c['receipt-bundle'] = obj({'schema_version': VERSION, 'receipt': ref('execution-receipt-envelope'), 'action': ref('action-intent'), 'decision': ref('policy-decision-envelope'), 'policy': ref('policy-bundle-envelope'), 'evidence': array(ref('evidence-record-envelope')), 'delegations': array(ref('delegation-grant-envelope'), maximum=32), 'approvals': array(ref('approval-record-envelope')), 'checkpoint': ref('log-checkpoint-envelope'), 'inclusion': ref('inclusion-proof'), 'consistency': ref('consistency-proof'), 'key_history': array(ref('key-history'))}, ['action', 'decision', 'policy', 'evidence', 'delegations', 'approvals', 'checkpoint', 'inclusion', 'consistency', 'key_history'])
    c['receipt-bundle-v1-1'] = obj({'schema_version': VERSION_11, 'receipt': ref('execution-receipt-envelope'), 'action': ref('action-intent'), 'decision': ref('policy-decision-envelope'), 'policy': ref('policy-bundle-envelope'), 'signal_evidence': array(ref11('decision-signal-attestation-v1-1'), maximum=128), 'evidence': array(ref('evidence-record-envelope')), 'delegations': array(ref('delegation-grant-envelope'), maximum=32), 'approvals': array(ref('approval-record-envelope')), 'checkpoint': ref('log-checkpoint-envelope'), 'inclusion': ref('inclusion-proof'), 'consistency': ref('consistency-proof'), 'key_history': array(ref('key-history'))}, ['action', 'decision', 'policy', 'signal_evidence', 'evidence', 'delegations', 'approvals', 'checkpoint', 'inclusion', 'consistency', 'key_history'])
    c['execute-request'] = obj({'schema_version': VERSION, 'idempotency_key': ID})
    c['evaluate-request'] = obj({'schema_version': VERSION, 'idempotency_key': ID})
    c['approval-request'] = obj({'schema_version': VERSION, 'idempotency_key': ID, 'disposition': enum(['APPROVED', 'DENIED'])})
    c['external-execution-request'] = obj({'schema_version': VERSION, 'idempotency_key': ID, 'result': enum(['SUCCEEDED', 'FAILED', 'PARTIAL', 'CANCELLED', 'UNKNOWN']), 'evidence_refs': array(REFERENCE), 'assurance': {'const': 'SDK_GATED'}})
    c['operation-response'] = obj({'schema_version': VERSION, 'action_id': ID, 'operation_id': ID, 'state': ref('action-state')})
    c['decision-response'] = {'oneOf': [obj({'schema_version': VERSION, 'status': {'const': 'PENDING'}, 'action_id': ID, 'state': ref('action-state')}), obj({'schema_version': VERSION, 'status': {'const': 'DECIDED'}, 'action_id': ID, 'decision': ref('policy-decision-envelope'), 'state': ref('action-state')})]}
    c['receipt-response'] = {'oneOf': [obj({'schema_version': VERSION, 'status': {'const': 'PENDING'}, 'action_id': ID, 'state': ref('action-state')}), obj({'schema_version': VERSION, 'status': {'const': 'AVAILABLE'}, 'action_id': ID, 'bundle': ref('receipt-bundle')})]}
    c['events-response'] = obj({'schema_version': VERSION, 'events': array(ref('event'), maximum=100), 'next_cursor': ID}, ['next_cursor'])
    c['task-reference-request'] = obj({'schema_version': VERSION, 'task_id': ID, 'document': {'type': 'object'}})
    c['task-reference-result'] = obj({'content_digest': DIGEST, 'evidence_id': ID, 'trust_class': {'const': 'agent_asserted'}})
    from delegation_catalog import extend
    extend(c, scope, parent)
    return c

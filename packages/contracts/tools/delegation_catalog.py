"""T03 closed unsigned families; signed grant 1.0 remains unchanged."""
def extend(c, scope, ancestry):
    from catalog import obj, record, ref, array, enum, ID, TIME, POS, UINT, BOOL, DIGEST, VERSION, REFERENCE, CONSTRAINT, AWS_ARN, IAM_PERMISSION
    depth = {'type': 'integer', 'minimum': 0, 'maximum': 32}
    bounds = {'scope': scope, 'not_before': TIME, 'expires_at': TIME, 'max_uses': POS, 'max_depth': depth, 'allow_redelegation': BOOL}
    c['delegation-root-authority'] = record({'authority_id': ID, 'organization_id': ID, 'issuer_principal_id': ID, **bounds, 'installed_at': TIME})
    c['delegation-agent-ceiling'] = record({'ceiling_id': ID, 'organization_id': ID, 'agent_id': ID, 'scope': scope, 'not_before': TIME, 'expires_at': TIME})
    c['delegation-create-request'] = obj({'schema_version': VERSION, 'subject_principal_id': ID, 'ancestry': ancestry, **bounds, 'idempotency_key': ID})
    c['delegation-import-request'] = obj({'schema_version': VERSION, 'envelope': ref('delegation-grant-envelope'), 'idempotency_key': ID})
    c['delegation-revoke-request'] = obj({'schema_version': VERSION, 'grant_id': ID, 'expected_version': POS, 'idempotency_key': ID})
    c['delegation-admin-revoke-request'] = record({'target_kind': enum(['root', 'grant', 'ceiling']), 'target_id': ID, 'expected_version': POS, 'idempotency_key': ID})
    c['delegation-install-request'] = obj({'schema_version': VERSION, 'object': {'oneOf': [ref('delegation-root-authority'), ref('delegation-agent-ceiling')]}, 'idempotency_key': ID})
    c['delegation-trust-request'] = obj({'schema_version': VERSION, 'tenant_id': ID, 'expected_revision': UINT})
    c['delegation-inspect-request'] = obj({'schema_version': VERSION, 'leaf_id': ID})
    # Facts are proposals at the workload interface. Trusted normalizers compose
    # this same record internally; no validation result grants execution.
    action_facts = obj({
        'schema_version': VERSION, 'action_id': ID, 'action_digest': DIGEST,
        'action_type': enum(['local.conformance','deploy.promote','deploy.rollback','cloud.resource.delete','deploy.create','code.merge','artifact.publish','iam.role.grant','database.delete','database.write','kubernetes.deployment.image.update','secret.read','code.release']),
        'resource_id': ID, 'environment': ID, 'task_ids': array(ID, 1, 1024, True),
        'region': ID, 'mutation_count': UINT, 'iam_role_arn': AWS_ARN, 'iam_principal_arn': AWS_ARN,
        'iam_permissions': array(IAM_PERMISSION, 1, 256, True), 'iam_resource_arns': array(AWS_ARN, 1, 256, True),
        'secret_purpose': ID, 'secret_version': ID, 'secret_recipient': ID,
        'release_tag': {'type': 'string', 'pattern': '^v[0-9][A-Za-z0-9._-]{0,125}$'},
        'release_commit_sha': {'type': 'string', 'pattern': '^[0-9a-f]{40}$'}, 'release_artifact_digest': DIGEST,
    }, ['secret_purpose','secret_version','secret_recipient','region','mutation_count','iam_role_arn','iam_principal_arn','iam_permissions','iam_resource_arns','release_tag','release_commit_sha','release_artifact_digest'])
    action_facts['allOf'] = [{'if': {'properties': {'action_type': {'const': 'iam.role.grant'}}, 'required': ['action_type']}, 'then': {'required': ['iam_role_arn','iam_principal_arn','iam_permissions','iam_resource_arns']}}]
    action_facts['allOf'].append({'if': {'properties': {'action_type': {'const': 'secret.read'}}, 'required': ['action_type']}, 'then': {'required': ['secret_purpose','secret_version','secret_recipient']}})
    action_facts['allOf'].append({'if': {'properties': {'action_type': {'const': 'code.release'}}, 'required': ['action_type']}, 'then': {'required': ['release_tag','release_commit_sha','release_artifact_digest']}})
    c['delegation-action-facts'] = action_facts
    c['delegation-validation-request'] = obj({'schema_version': VERSION, 'leaf_id': ID, 'facts': ref('delegation-action-facts'), 'expected_state_digest': DIGEST}, ['expected_state_digest'])
    versioned = obj({'id': ID, 'digest': DIGEST, 'version': POS})
    trust = obj({'profile_kind': enum(['identity','delegation']), 'profile_id': ID, 'revision': POS, 'key_digest': DIGEST})
    c['delegation-state'] = record({'organization_id': ID, 'principal_id': ID, 'agent_id': ID, 'instance_id': ID, 'identity_generation': POS, 'delegation_generation': POS, 'trust_refs': array(trust, 2, 2), 'root_ref': versioned, 'ceiling_ref': versioned, 'chain': array(versioned, 1, 32), 'effective_scope': scope, 'valid_until': TIME, 'obligations': array(CONSTRAINT, 0, 256)})
    c['delegation-validation-result'] = obj({'schema_version': VERSION, 'status': {'const': 'VALID'}, 'tenant_id': ID, 'action_id': ID, 'state_digest': DIGEST, 'snapshot': ref('delegation-state')})
    c['delegation-mutation-result'] = record({'object_id': ID, 'digest': DIGEST, 'status': enum(['active','revoked']), 'version': POS, 'delegation_generation': POS, 'event_id': ID, 'envelope': ref('delegation-grant-envelope')}, ['envelope'])
    c['delegation-event'] = record({'event_id': ID, 'principal_id': ID, 'operation': enum(['install','import','revoke','inspect','validate','reserve','consume','release','trust']), 'object_id': ID, 'version': POS, 'delegation_generation': POS, 'occurred_at': TIME, 'action_id': ID}, ['action_id'])
    c['delegation-service-request'] = {'oneOf': [obj({'schema_version': VERSION, 'operation': {'const': op}, 'body': ref(schema)}) for op, schema in [('create','delegation-create-request'), ('import','delegation-import-request'), ('revoke','delegation-revoke-request'), ('inspect','delegation-inspect-request'), ('validate','delegation-validation-request'), ('install','delegation-install-request'), ('admin-revoke','delegation-admin-revoke-request'), ('refresh-trust','delegation-trust-request')]]}

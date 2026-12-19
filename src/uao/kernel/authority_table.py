"""Authority table (round 5, P8): I-BIND + I-PROV per message.

One row per KERNEL_ABI message (the per-profile dispatch
tables in kernel_host).  Every authority/value field is
classified by provenance:

- ``ledger``: the value must exist in the kernel MAC ledger;
- ``recomputed``: the kernel recomputes the digest/MAC itself;
- ``compared``: the carrier value is only compared against
  the ledger/definition, never trusted (``check`` names the
  test that refuses a mismatching value).

tests/kernel/test_authority_table.py enumerates KERNEL_ABI
and fails on a message without a row, a field without a
classification, or a compared field whose named check
does not exist (E18).  A new message cannot be born
outside I-BIND/I-PROV.
"""

from __future__ import annotations

AUTHORITY_TABLE: dict[str, dict[str, dict[str, str]]] = {
    'action_digest': {
        'actor': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'arguments': {"source": 'compared', "binds": 'kernel-resolved task definition arguments', "check": 'test_e4_kernel_resolves_references'},
        'component_id': {"source": 'compared', "binds": 'plan task definition / catalog', "check": 'test_e3_execute_must_match_task_definition'},
        'context': {"source": 'compared', "binds": 'registered context pack (inline refused)', "check": 'test_a2_inline_context_refused'},
        'context_id': {"source": 'ledger', "binds": 'registered context pack'},
        'grant_id': {"source": 'ledger', "binds": 'kernel grant ledger + state'},
        'idempotency_key': {"source": 'compared', "binds": 'ledger attempt key; kernel-derived for plan tasks', "check": 'test_e3_execute_must_match_task_definition'},
        'operation_id': {"source": 'compared', "binds": 'plan task definition / catalog', "check": 'test_e3_execute_must_match_task_definition'},
        'resource': {"source": 'compared', "binds": 'task resource / operation template', "check": 'test_e3_execute_must_match_task_definition'},
        'session_id': {"source": 'ledger', "binds": 'kernel actor session table'},
        'session_mac': {"source": 'recomputed', "binds": 'session key MAC over request'},
    },
    'actor_bind': {
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'bound_runtime_principal': {"source": 'compared', "binds": 'actor binding row', "check": 'test_d1_owner_cannot_bind_registered_human'},
        'deployment_id': {"source": 'compared', "binds": 'signed binding fields', "check": 'test_deployment_tenant_mismatch'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'expires_at': {"source": 'compared', "binds": 'signed binding/approval expiry', "check": 'test_expired_grant_is_denied_by_policy'},
        'human_binding_max_hours': {"source": 'compared', "binds": 'human binding policy bound', "check": 'test_d1_owner_cannot_bind_registered_human'},
        'kind': {"source": 'compared', "binds": 'identity namespace kind', "check": 'test_colon_identity_cannot_pollute_another_quota'},
        'org_id': {"source": 'compared', "binds": 'signed binding fields', "check": 'test_d1_owner_cannot_bind_registered_human'},
        'tenant_id': {"source": 'compared', "binds": 'signed binding fields', "check": 'test_create_cannot_override_snapshot_tenant'},
    },
    'actor_binding_revoke': {
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'bound_runtime_principal': {"source": 'compared', "binds": 'actor binding row', "check": 'test_d1_owner_cannot_bind_registered_human'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
    },
    'actor_session_close': {
        'session_id': {"source": 'ledger', "binds": 'kernel actor session table'},
        'session_mac': {"source": 'recomputed', "binds": 'session key MAC over request'},
    },
    'actor_session_open': {
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'bound_runtime_principal': {"source": 'compared', "binds": 'actor binding row', "check": 'test_d1_owner_cannot_bind_registered_human'},
        'context_id': {"source": 'ledger', "binds": 'registered context pack'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'grant_id': {"source": 'ledger', "binds": 'kernel grant ledger + state'},
        'parent_session_id': {"source": 'ledger', "binds": 'kernel actor session table'},
        'parent_session_mac': {"source": 'recomputed', "binds": 'parent session MAC'},
        'plan_approval_id': {"source": 'ledger', "binds": 'MAC-saved approval document'},
        'session_binding_digest': {"source": 'recomputed', "binds": 'actor+runtime+context+grant'},
        'simulated_proof': {"source": 'compared', "binds": 'simulated-only session proof label', "check": 'test_d12_runtime_cannot_mint_actor_session'},
        'ttl_seconds': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
    },
    'admin_join': {
        'controller': {"source": 'compared', "binds": 'enrollment envelope controller', "check": 'test_a7_fresh_universal_service_no_owner_enrolled'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'key_hex': {"source": 'compared', "binds": 'enrollment envelope fingerprint', "check": 'test_a7_fresh_universal_service_no_owner_enrolled'},
        'kind': {"source": 'compared', "binds": 'identity namespace kind', "check": 'test_colon_identity_cannot_pollute_another_quota'},
        'principal_id': {"source": 'ledger', "binds": 'principal registry'},
    },
    'approval_request': {
        'action_digest': {"source": 'recomputed', "binds": 'canonical action fields'},
        'actor': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'context_id': {"source": 'ledger', "binds": 'registered context pack'},
        'grant_id': {"source": 'ledger', "binds": 'kernel grant ledger + state'},
        'session_id': {"source": 'ledger', "binds": 'kernel actor session table'},
        'session_mac': {"source": 'recomputed', "binds": 'session key MAC over request'},
        'summary': {"source": 'compared', "binds": 'approval request summary vs action digest', "check": 'test_a6_approval_request_spoofed_requester_refused'},
    },
    'approvals': {
    },
    'approve': {
        'approval_id': {"source": 'ledger', "binds": 'kernel approval store'},
        'approver': {"source": 'compared', "binds": 'simulated-only approver field', "check": 'test_a10_approve_approver_dict_unknown_field'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
    },
    'attempt_result': {
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'attempt_id': {"source": 'ledger', "binds": 'kernel attempt ledger row'},
        'idempotency_key': {"source": 'compared', "binds": 'ledger attempt key; kernel-derived for plan tasks', "check": 'test_e3_execute_must_match_task_definition'},
        'operation_key': {"source": 'compared', "binds": 'ledger attempt operation', "check": 'test_e1_attempt_must_belong_to_plan_task'},
    },
    'audit_note': {
        'event_type': {"source": 'compared', "binds": 'external.* audit namespace only', "check": 'test_a15_auditor_scripts_all_refused'},
        'payload': {"source": 'compared', "binds": 'audit note payload (external namespace)', "check": 'test_a15_auditor_scripts_all_refused'},
        'subject': {"source": 'compared', "binds": 'grant template / audit subject', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
    },
    'catalog': {
    },
    'context_register': {
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'fields': {"source": 'recomputed', "binds": 'context digest over fields'},
    },
    'demo_info': {
    },
    'enroll': {
        'controller': {"source": 'compared', "binds": 'enrollment envelope controller', "check": 'test_a7_fresh_universal_service_no_owner_enrolled'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'envelopes': {"source": 'recomputed', "binds": 'signed enrollment fields'},
        'key_alg': {"source": 'compared', "binds": 'principal registry key algorithm', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'key_hex': {"source": 'compared', "binds": 'enrollment envelope fingerprint', "check": 'test_a7_fresh_universal_service_no_owner_enrolled'},
        'kind': {"source": 'compared', "binds": 'identity namespace kind', "check": 'test_colon_identity_cannot_pollute_another_quota'},
        'no_peercred': {"source": 'compared', "binds": 'enrollment envelope declaration', "check": 'test_declared_no_peercred_must_be_envelope_bound'},
        'os_uid': {"source": 'compared', "binds": 'enrollment envelope os_uid', "check": 'test_declared_no_peercred_must_be_envelope_bound'},
        'principal_id': {"source": 'ledger', "binds": 'principal registry'},
        'public_key': {"source": 'compared', "binds": 'enrollment/rotation envelope fingerprint', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'roles': {"source": 'compared', "binds": 'enrollment envelope roles', "check": 'test_a7_fresh_universal_service_no_owner_enrolled'},
    },
    'execute': {
        'actor': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'approval_id': {"source": 'ledger', "binds": 'kernel approval store'},
        'arguments': {"source": 'compared', "binds": 'kernel-resolved task definition arguments', "check": 'test_e4_kernel_resolves_references'},
        'attempt_no': {"source": 'compared', "binds": 'kernel-derived idempotency key input', "check": 'test_e3_execute_must_match_task_definition'},
        'budget_cost': {"source": 'compared', "binds": 'grant budget ledger', "check": 'test_budget_units_enforced_by_policy'},
        'component_id': {"source": 'compared', "binds": 'plan task definition / catalog', "check": 'test_e3_execute_must_match_task_definition'},
        'context': {"source": 'compared', "binds": 'registered context pack (inline refused)', "check": 'test_a2_inline_context_refused'},
        'context_id': {"source": 'ledger', "binds": 'registered context pack'},
        'grant_id': {"source": 'ledger', "binds": 'kernel grant ledger + state'},
        'idempotency_key': {"source": 'compared', "binds": 'ledger attempt key; kernel-derived for plan tasks', "check": 'test_e3_execute_must_match_task_definition'},
        'operation_id': {"source": 'compared', "binds": 'plan task definition / catalog', "check": 'test_e3_execute_must_match_task_definition'},
        'plan_id': {"source": 'ledger', "binds": 'MAC-saved plan record'},
        'resource': {"source": 'compared', "binds": 'task resource / operation template', "check": 'test_e3_execute_must_match_task_definition'},
        'session_id': {"source": 'ledger', "binds": 'kernel actor session table'},
        'session_mac': {"source": 'recomputed', "binds": 'session key MAC over request'},
        'task_id': {"source": 'ledger', "binds": 'task in MAC-saved plan'},
        'task_phase': {"source": 'compared', "binds": 'task definition phase operation', "check": 'test_e3_execute_must_match_task_definition'},
    },
    'grant_issue_child': {
        'budget_units': {"source": 'compared', "binds": 'signed grant/approval bounds', "check": 'test_e8_approval_bounds_refuse'},
        'context_pack_id': {"source": 'ledger', "binds": 'registered context pack'},
        'max_calls': {"source": 'compared', "binds": 'signed grant/approval bounds', "check": 'test_e8_approval_bounds_refuse'},
        'operations': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'parent_grant_id': {"source": 'ledger', "binds": 'kernel grant ledger'},
        'resources': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'scopes': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'subject': {"source": 'compared', "binds": 'grant template / audit subject', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'ttl_seconds': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
    },
    'grant_issue_root': {
        'allow_wildcard': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_numeric_loopback_and_wildcard_hosts_rejected'},
        'budget_units': {"source": 'compared', "binds": 'signed grant/approval bounds', "check": 'test_e8_approval_bounds_refuse'},
        'context_pack_id': {"source": 'ledger', "binds": 'registered context pack'},
        'depth_remaining': {"source": 'compared', "binds": 'parent grant depth ledger', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'issuer_envelope': {"source": 'recomputed', "binds": 'root grant fields digest'},
        'max_calls': {"source": 'compared', "binds": 'signed grant/approval bounds', "check": 'test_e8_approval_bounds_refuse'},
        'operations': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'resources': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'scopes': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'simulated_issuer': {"source": 'compared', "binds": 'simulated-only issuer label', "check": 'test_demo_labels_simulated_approval_and_seeding'},
        'subject': {"source": 'compared', "binds": 'grant template / audit subject', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
        'ttl_seconds': {"source": 'compared', "binds": 'signed grant fields digest', "check": 'test_a3_grant_issue_root_without_issuer_signature_refused'},
    },
    'grant_status': {
        'grant_id': {"source": 'ledger', "binds": 'kernel grant ledger + state'},
    },
    'has_attempt': {
        'actor': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'idempotency_key': {"source": 'compared', "binds": 'ledger attempt key; kernel-derived for plan tasks', "check": 'test_e3_execute_must_match_task_definition'},
        'operation_key': {"source": 'compared', "binds": 'ledger attempt operation', "check": 'test_e1_attempt_must_belong_to_plan_task'},
    },
    'human_tasks': {
    },
    'identity_conflict_resolve': {
        'human_envelope': {"source": 'recomputed', "binds": 'human act digest'},
        'identity_id': {"source": 'ledger', "binds": 'identity namespace index'},
        'kind': {"source": 'compared', "binds": 'identity namespace kind', "check": 'test_colon_identity_cannot_pollute_another_quota'},
        'owner_envelope': {"source": 'recomputed', "binds": 'signed fields digest'},
    },
    'identity_rotate': {
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'principal_id': {"source": 'ledger', "binds": 'principal registry'},
        'public_key': {"source": 'compared', "binds": 'enrollment/rotation envelope fingerprint', "check": 'test_e18_authority_table_covers_kernel_abi'},
    },
    'inbox_scan': {
        'inbox': {"source": 'compared', "binds": 'inbox directory scan bounds', "check": 'test_a9_single_admin_inbox_cannot_reach_enabled_silently'},
        'submitted_by': {"source": 'compared', "binds": 'signing CLI principal', "check": 'test_a9_single_admin_inbox_cannot_reach_enabled_silently'},
    },
    'inbox_stage': {
        'actor_identity': {"source": 'compared', "binds": 'signed gate envelope signer', "check": 'test_a9_single_admin_inbox_cannot_reach_enabled_silently'},
        'component_id': {"source": 'compared', "binds": 'plan task definition / catalog', "check": 'test_e3_execute_must_match_task_definition'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'reason': {"source": 'compared', "binds": 'signed stage envelope reason', "check": 'test_a9_single_admin_inbox_cannot_reach_enabled_silently'},
        'second_actor': {"source": 'compared', "binds": 'second envelope signer', "check": 'test_a9_single_admin_inbox_cannot_reach_enabled_silently'},
        'second_envelope': {"source": 'recomputed', "binds": 'second actor act digest'},
        'stage': {"source": 'compared', "binds": 'inbox lifecycle stage table', "check": 'test_a9_single_admin_inbox_cannot_reach_enabled_silently'},
        'version': {"source": 'ledger', "binds": 'component registry version row'},
    },
    'inbox_status': {
        'component_id': {"source": 'compared', "binds": 'plan task definition / catalog', "check": 'test_e3_execute_must_match_task_definition'},
        'version': {"source": 'ledger', "binds": 'component registry version row'},
    },
    'orchestration_load': {
    },
    'outcome_record': {
        'error': {"source": 'compared', "binds": 'task record error state', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'latency_ms': {"source": 'compared', "binds": 'task record display field', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'operation_key': {"source": 'compared', "binds": 'ledger attempt operation', "check": 'test_e1_attempt_must_belong_to_plan_task'},
        'success': {"source": 'compared', "binds": 'ledger attempt status', "check": 'test_non_dict_handler_result_is_unknown_outcome'},
    },
    'plan_approval_register': {
        'document': {"source": 'recomputed', "binds": 'plan_approval_digest over fields'},
    },
    'plan_save': {
        'record': {"source": 'compared', "binds": 'plan definition digest / approval document', "check": 'test_e6_plan_edit_after_approval_refused'},
    },
    'principal_revoke': {
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
        'principal_id': {"source": 'ledger', "binds": 'principal registry'},
    },
    'reconcile': {
        'case_id': {"source": 'ledger', "binds": 'kernel reconciliation case'},
        'confirmed_result': {"source": 'compared', "binds": 'ledger attempt result', "check": 'test_effect_recorded_once_and_reconciles_after_lease_loss'},
        'evidence': {"source": 'compared', "binds": 'kernel ledger evidence for outcome', "check": 'test_claim_only_evidence_and_mismatched_evidence_fail'},
        'resolution': {"source": 'compared', "binds": 'reconciliation case state', "check": 'test_effect_recorded_once_and_reconciles_after_lease_loss'},
    },
    'record_save': {
        'record': {"source": 'compared', "binds": 'plan definition digest / approval document', "check": 'test_e6_plan_edit_after_approval_refused'},
        'table': {"source": 'compared', "binds": 'simulated-only table allowlist', "check": 'test_d4_record_rpc_absent_on_universal_service'},
    },
    'records_load': {
        'table': {"source": 'compared', "binds": 'simulated-only table allowlist', "check": 'test_d4_record_rpc_absent_on_universal_service'},
    },
    'reject': {
        'approval_id': {"source": 'ledger', "binds": 'kernel approval store'},
        'envelope': {"source": 'recomputed', "binds": 'signed payload digest + signer registry'},
    },
    'status': {
    },
    'task_transition': {
        'actor_id': {"source": 'compared', "binds": 'actor binding to signing wrapper', "check": 'test_a1_actor_not_bound_to_signer_refused'},
        'approval_id': {"source": 'ledger', "binds": 'kernel approval store'},
        'attempt_id': {"source": 'ledger', "binds": 'kernel attempt ledger row'},
        'attempts': {"source": 'compared', "binds": 'task record attempt count', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'compensation_attempt_id': {"source": 'ledger', "binds": 'kernel attempt ledger row'},
        'compensation_idempotency_key': {"source": 'compared', "binds": 'ledger compensation attempt key', "check": 'test_compensation_reverse_dependency_order_via_gateway'},
        'compensation_operation_key': {"source": 'compared', "binds": 'ledger compensation attempt', "check": 'test_compensation_reverse_dependency_order_via_gateway'},
        'compensation_result_digest': {"source": 'compared', "binds": 'ledger compensation attempt result', "check": 'test_compensation_reverse_dependency_order_via_gateway'},
        'context_id': {"source": 'ledger', "binds": 'registered context pack'},
        'error': {"source": 'compared', "binds": 'task record error state', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'human_task_id': {"source": 'ledger', "binds": 'kernel human task / ledger result'},
        'idempotency_key': {"source": 'compared', "binds": 'ledger attempt key; kernel-derived for plan tasks', "check": 'test_e3_execute_must_match_task_definition'},
        'latency_ms': {"source": 'compared', "binds": 'task record display field', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'operation_key': {"source": 'compared', "binds": 'ledger attempt operation', "check": 'test_e1_attempt_must_belong_to_plan_task'},
        'plan_id': {"source": 'ledger', "binds": 'MAC-saved plan record'},
        'result': {"source": 'compared', "binds": 'ledger attempt result (mirror never trusted)', "check": 'test_d5_forged_task_state_refused_on_resume'},
        'result_digest': {"source": 'compared', "binds": 'ledger attempt result digest', "check": 'test_d5_forged_task_state_refused_on_resume'},
        'result_trust': {"source": 'compared', "binds": 'kernel-stamped result trust', "check": 'test_t7_status_declares_trust_model_and_peercred'},
        'selected_operation': {"source": 'compared', "binds": 'catalog operation selection', "check": 'test_a12_read_operation_invented_resource_refused'},
        'selection_reason': {"source": 'compared', "binds": 'catalog selection', "check": 'test_a12_read_operation_invented_resource_refused'},
        'shortlist': {"source": 'compared', "binds": 'catalog shortlist', "check": 'test_a12_read_operation_invented_resource_refused'},
        'status': {"source": 'compared', "binds": 'legal task/plan transition table', "check": 'test_e18_authority_table_covers_kernel_abi'},
        'task_id': {"source": 'ledger', "binds": 'task in MAC-saved plan'},
        'updated_at': {"source": 'compared', "binds": 'task record display field', "check": 'test_e18_authority_table_covers_kernel_abi'},
    },
    'universal_info': {
    },
}

import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.ts';
import { runtimeInvocationCapabilities } from '../../../../packages/security-kernel/src/runtime-invocation-capabilities.ts';
import {
  onboardingActions,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.ts';
const capabilities = runtimeInvocationCapabilities.map((value) => `'${value}'`).join(',');

/** Runtime role templates and direct grants reuse the exact ordinary governed
 * role/assignment operation. They cannot use administrative V2 grant evidence. */
export const runtimeRoleGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_runtime_role()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.role_class='${authorityRoleClasses.administrative}' THEN RETURN NEW; END IF;
 PERFORM openpc.assert_request_context(true);
 IF NEW.role_class<>'${authorityRoleClasses.runtime}' OR cardinality(NEW.action_intent_ids)<>0
  OR cardinality(NEW.permission_operation_ids)<>0 OR NEW.origin<>'GOVERNED'
  OR NEW.bootstrap_mandate_id IS NOT NULL
  OR NOT NEW.runtime_capability_ids<@ARRAY[${capabilities}]::text[]
  OR NEW.runtime_capability_ids IS DISTINCT FROM ARRAY(SELECT DISTINCT value COLLATE "C"
    FROM unnest(NEW.runtime_capability_ids) value ORDER BY value COLLATE "C")
 THEN RAISE EXCEPTION 'PC-IDENTITY-1002-RUNTIME-ROLE'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS runtime_role_scope ON control.authority_role;
CREATE TRIGGER runtime_role_scope BEFORE INSERT OR UPDATE ON control.authority_role
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_runtime_role();

CREATE OR REPLACE FUNCTION openpc.runtime_authority_origin_candidate(p_participant uuid,p_privacy uuid,p_aggregate text,p_id uuid,p_operation uuid)
RETURNS control.mutation_candidate LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE candidate control.mutation_candidate; selected_catalog_operation text;
BEGIN
 IF p_aggregate NOT IN ('role','assignment') OR NOT openpc.matches_participant(p_participant)
  OR NOT openpc.matches_privacy(p_privacy) OR p_operation<>openpc.current_operation_id()
 THEN RAISE EXCEPTION 'PC-AUTH-0005-RUNTIME-AUTHORITY-CONTEXT'; END IF;
 selected_catalog_operation:=CASE p_aggregate WHEN 'role' THEN '${onboardingOperations.createRole}' ELSE '${onboardingOperations.createAssignment}' END;
 SELECT c.* INTO STRICT candidate FROM control.mutation_candidate c
  JOIN control.approval_request approval ON approval.participant_id=c.participant_id AND approval.privacy_domain_id=c.privacy_domain_id
   AND approval.subject_type='CONFIGURATION_CANDIDATE' AND approval.subject_id=c.mutation_candidate_id
   AND approval.subject_digest=c.candidate_digest AND approval.subject_version=c.expected_revision
   AND approval.maker_principal_id=c.maker_principal_id AND approval.state='APPROVED'
  JOIN control.approval_decision_record decision ON decision.participant_id=approval.participant_id
   AND decision.privacy_domain_id=approval.privacy_domain_id AND decision.approval_request_id=approval.approval_request_id
   AND decision.decision='APPROVE' AND decision.candidate_digest=c.candidate_digest AND decision.aggregate_version=0
   AND decision.approver_principal_id<>approval.maker_principal_id
  JOIN control.mutation_evidence evidence ON evidence.participant_id=c.participant_id AND evidence.privacy_domain_id=c.privacy_domain_id
   AND evidence.operation_id=p_operation AND evidence.catalog_operation_id=c.catalog_operation_id
   AND evidence.action_intent_id=c.action_intent_id AND evidence.aggregate_type=p_aggregate AND evidence.aggregate_id=p_id
   AND evidence.aggregate_version=c.expected_revision
   AND evidence.principal_id=c.maker_principal_id AND evidence.checker_principal_id=decision.approver_principal_id
   AND evidence.approval_request_id=approval.approval_request_id AND evidence.candidate_digest=c.candidate_digest
   AND evidence.evidence_cbor=decision.evidence_cbor AND evidence.cose_sign1=decision.cose_sign1
   AND evidence.evidence_digest=sha256(evidence.evidence_cbor) AND evidence.mfa_challenge_id IS NOT NULL
   AND evidence.webauthn_assertion_binding_digest IS NOT NULL
  JOIN control.idempotency_record committed ON committed.participant_id=c.participant_id AND committed.privacy_domain_id=c.privacy_domain_id
   AND committed.operation_id=p_operation AND committed.principal_id=c.maker_principal_id
   AND committed.catalog_operation_id=c.catalog_operation_id AND committed.action_intent_id=c.action_intent_id
   AND committed.input_digest=c.candidate_digest AND committed.terminal_state='COMMITTED'
   AND committed.expected_aggregate_version=c.expected_revision AND committed.result_aggregate_version=1
   AND committed.webauthn_assertion_binding_digest=evidence.webauthn_assertion_binding_digest
  JOIN control.outbox_event event ON event.participant_id=c.participant_id AND event.privacy_domain_id=c.privacy_domain_id
   AND event.aggregate_type=p_aggregate AND event.aggregate_id=p_id
   AND event.event_type='openpc.'||p_aggregate||'.mutation.committed.v1'
   AND event.payload_cbor=evidence.evidence_cbor AND event.payload_digest=evidence.evidence_digest AND event.cose_sign1=evidence.cose_sign1
   AND event.webauthn_assertion_binding_digest=evidence.webauthn_assertion_binding_digest
  JOIN control.session maker ON maker.participant_id=c.participant_id AND maker.session_id=c.maker_session_id
   AND maker.principal_id=c.maker_principal_id AND maker.context_mode='PARTICIPANT' AND maker.privacy_domain_id=p_privacy
  WHERE c.participant_id=p_participant AND c.privacy_domain_id=p_privacy AND c.resource_id=p_id
   AND c.catalog_operation_id=selected_catalog_operation AND c.expected_revision=0 AND c.state='CONSUMED' AND c.consumed_operation_id=p_operation;
 RETURN candidate;
END $$;

CREATE OR REPLACE FUNCTION openpc.require_runtime_role_origin()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE candidate control.mutation_candidate; expected jsonb;
BEGIN
 IF NEW.role_class<>'${authorityRoleClasses.runtime}' THEN RETURN NULL; END IF;
 candidate:=openpc.runtime_authority_origin_candidate(NEW.participant_id,openpc.current_privacy_domain_id(),'role',NEW.authority_role_id,openpc.current_operation_id());
 expected:=jsonb_build_object('id',NEW.authority_role_id::text,'participantId',NEW.participant_id::text,'roleId',NEW.role_id,
  'displayName',NEW.display_name,'roleClass',NEW.role_class,'runtimeCapabilityIds',to_jsonb(NEW.runtime_capability_ids),
  'actionIntentIds','[]'::jsonb,'permissionOperationIds','[]'::jsonb,'state','ACTIVE');
 IF candidate.candidate_document IS DISTINCT FROM expected OR candidate.maker_principal_id<>NEW.created_by_principal_id
  OR candidate.action_intent_id<>'${onboardingActions.updateParticipant}'
 THEN RAISE EXCEPTION 'PC-AUTH-0005-RUNTIME-ROLE-ORIGIN'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS runtime_role_origin ON control.authority_role;
CREATE CONSTRAINT TRIGGER runtime_role_origin AFTER INSERT ON control.authority_role
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_runtime_role_origin();

CREATE OR REPLACE FUNCTION openpc.guard_runtime_assignment()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE role_row control.authority_role; envelope control.authority_envelope; proposal jsonb; scope jsonb;
BEGIN
 IF NEW.state NOT IN ('ACTIVE','SUSPENDED') THEN RETURN NEW; END IF;
 SELECT * INTO role_row FROM control.authority_role WHERE participant_id=NEW.participant_id AND role_id=NEW.role_id;
 IF coalesce(role_row.role_class,'')<>'${authorityRoleClasses.runtime}' AND cardinality(NEW.runtime_capability_ids)=0 THEN RETURN NEW; END IF;
 PERFORM openpc.assert_request_context(true);
 IF role_row.role_class IS DISTINCT FROM '${authorityRoleClasses.runtime}' OR role_row.state<>'ACTIVE'
  OR NOT NEW.runtime_capability_ids<@role_row.runtime_capability_ids OR cardinality(NEW.action_intent_ids)<>0
  OR NEW.authority_group_id IS NOT NULL OR cardinality(NEW.privacy_domain_ids)<>1
  OR NEW.privacy_domain_ids[1] IS DISTINCT FROM openpc.current_privacy_domain_id()::text
  OR NOT isfinite(lower(NEW.valid_during)) OR NOT isfinite(upper(NEW.valid_during))
 THEN RAISE EXCEPTION 'PC-IDENTITY-1002-RUNTIME-ASSIGNMENT-SCOPE'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.principal subject WHERE participant_id=NEW.participant_id
  AND principal_id=NEW.principal_id AND state='ACTIVE' AND kind IN ('USER','WORKLOAD')
  AND (kind='WORKLOAD' OR EXISTS(SELECT 1 FROM control.participant_membership membership
    WHERE membership.participant_id=subject.participant_id AND membership.membership_id=subject.principal_id)))
 THEN RAISE EXCEPTION 'PC-IDENTITY-1002-RUNTIME-ASSIGNMENT-SUBJECT'; END IF;
 SELECT * INTO STRICT envelope FROM control.authority_envelope WHERE participant_id=NEW.participant_id AND authority_envelope_id=NEW.authority_envelope_id;
 IF envelope.representation<>'TYPED_V1' OR envelope.state<>'ACTIVE' OR envelope.delegation_epoch<>NEW.delegation_epoch
  OR NOT openpc.runtime_envelope_ceiling_current(NEW.authority_envelope_id)
 THEN RAISE EXCEPTION 'PC-IDENTITY-1002-RUNTIME-ASSIGNMENT-PARENT'; END IF;
 proposal:=openpc.business_cbor(envelope.semantic_cbor);
 scope:=jsonb_build_object('1',jsonb_build_object('1','[]'::jsonb,'2','[]'::jsonb,'3','[]'::jsonb,'4','[]'::jsonb,'5','[]'::jsonb,'6','[]'::jsonb,'7','[]'::jsonb),
  '2',jsonb_build_object('1',jsonb_build_array(openpc.business_uuid(NEW.participant_id)),
    '2',jsonb_build_array(openpc.business_uuid(NEW.privacy_domain_ids[1]::uuid)),
    '3',to_jsonb(NEW.resource_ids),'4','[]'::jsonb,'5','[]'::jsonb,'6',to_jsonb(NEW.risk_classes),'7',to_jsonb(NEW.runtime_capability_ids)),
  '3',extract(epoch FROM lower(NEW.valid_during))*1000000000,'4',extract(epoch FROM upper(NEW.valid_during))*1000000000,
  '5',CASE WHEN NEW.maker_checker_required THEN 1 ELSE 0 END,'6',CASE WHEN NEW.step_up_required THEN 1 ELSE 0 END,'7',NEW.onward_delegation_depth);
 IF NOT openpc.runtime_scope_within_ceiling(scope,proposal->'8') OR NOT openpc.runtime_scope_within_ceiling(scope,proposal->'9')
 THEN RAISE EXCEPTION 'PC-IDENTITY-1002-RUNTIME-ASSIGNMENT-BOUNDS'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS runtime_assignment_scope ON control.assignment;
CREATE TRIGGER runtime_assignment_scope BEFORE INSERT OR UPDATE ON control.assignment
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_runtime_assignment();

CREATE OR REPLACE FUNCTION openpc.require_runtime_assignment_origin()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE candidate control.mutation_candidate; permission jsonb; expected jsonb;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM control.authority_role WHERE participant_id=NEW.participant_id AND role_id=NEW.role_id
   AND role_class='${authorityRoleClasses.runtime}') THEN RETURN NULL; END IF;
 candidate:=openpc.runtime_authority_origin_candidate(NEW.participant_id,NEW.privacy_domain_ids[1]::uuid,'assignment',NEW.assignment_id,NEW.last_mutation_operation_id);
 permission:=jsonb_build_object('participantId',NEW.participant_id::text,'privacyDomainIds',to_jsonb(NEW.privacy_domain_ids),
  'actionIntentIds','[]'::jsonb,'capabilityIds',to_jsonb(NEW.runtime_capability_ids),'resourceIds',to_jsonb(NEW.resource_ids),'riskClasses',to_jsonb(NEW.risk_classes),
  'validFrom',to_char(lower(NEW.valid_during) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'validUntil',to_char(upper(NEW.valid_during) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'makerCheckerRequired',NEW.maker_checker_required,'stepUpRequired',NEW.step_up_required,'onwardDelegationDepth',NEW.onward_delegation_depth);
 IF NEW.scope_digest<>sha256(convert_to(openpc.signing_canonical_json(permission),'UTF8'))
 THEN RAISE EXCEPTION 'PC-IDENTITY-1002-RUNTIME-ASSIGNMENT-DIGEST'; END IF;
 expected:=permission||jsonb_build_object('assignmentId',NEW.assignment_id::text,'id',NEW.assignment_id::text,
  'principalId',NEW.principal_id::text,'authorityEnvelopeId',NEW.authority_envelope_id::text,'roleId',NEW.role_id,
  'state','ACTIVE','delegationEpoch','0','scopeDigest','sha256:'||encode(NEW.scope_digest,'hex'));
 IF NOT candidate.candidate_document ? 'capabilityIds' THEN expected:=expected-'capabilityIds'; END IF;
 IF candidate.candidate_document IS DISTINCT FROM expected OR candidate.maker_principal_id<>NEW.created_by_principal_id
  OR candidate.action_intent_id<>'${onboardingActions.createMember}'
 THEN RAISE EXCEPTION 'PC-AUTH-0005-RUNTIME-ASSIGNMENT-ORIGIN'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS runtime_assignment_origin ON control.assignment;
CREATE CONSTRAINT TRIGGER runtime_assignment_origin AFTER INSERT ON control.assignment
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_runtime_assignment_origin();
REVOKE ALL ON FUNCTION openpc.guard_runtime_role(),openpc.runtime_authority_origin_candidate(uuid,uuid,text,uuid,uuid),
 openpc.require_runtime_role_origin(),openpc.guard_runtime_assignment(),openpc.require_runtime_assignment_origin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.guard_runtime_role(),openpc.runtime_authority_origin_candidate(uuid,uuid,text,uuid,uuid),
 openpc.require_runtime_role_origin(),openpc.guard_runtime_assignment(),openpc.require_runtime_assignment_origin()
 TO openpc_control_runtime,openpc_control_platform_runtime;
`;

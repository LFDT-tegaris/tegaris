import {
  onboardingActions,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.ts';
import { participantRoleGrantResourceSql } from './participant-role-grant-guards.mjs';

/** A committed authority is immutable and must belong to one approved assignment. */
export const participantRoleAssignmentGuardsSql = `
ALTER TABLE control.participant_role_assignment_authority FORCE ROW LEVEL SECURITY;
GRANT SELECT,INSERT ON control.participant_role_assignment_authority TO openpc_control_runtime,openpc_control_platform_runtime;
GRANT SELECT ON control.participant_role_assignment_authority TO openpc_control_reader,openpc_control_worker,openpc_backup_operator;
GRANT SELECT,INSERT,UPDATE,DELETE ON control.participant_role_assignment_authority TO openpc_control_maintenance;

CREATE OR REPLACE FUNCTION openpc.guard_participant_role_assignment_authority()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PC-AUTH-0002-ROLE-ASSIGNMENT-IMMUTABLE'; END IF;
 IF openpc.current_action_intent_id()<>'${onboardingActions.createMember}'
  OR NEW.document->>'participantId' IS DISTINCT FROM NEW.participant_id::text
  OR NEW.document->>'privacyDomainId' IS DISTINCT FROM NEW.privacy_domain_id::text
  OR NEW.document->>'envelopeId' IS DISTINCT FROM NEW.envelope_id::text
  OR NEW.document->>'assignmentId' IS DISTINCT FROM NEW.assignment_id::text
  OR NEW.document->>'rootId' IS DISTINCT FROM NEW.root_id::text
  OR NEW.document->>'principalId' IS DISTINCT FROM NEW.membership_id::text
 THEN RAISE EXCEPTION 'PC-AUTH-0002-ROLE-ASSIGNMENT-BINDING'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER participant_role_assignment_authority_immutable BEFORE INSERT OR UPDATE OR DELETE
 ON control.participant_role_assignment_authority FOR EACH ROW EXECUTE FUNCTION openpc.guard_participant_role_assignment_authority();

CREATE OR REPLACE FUNCTION openpc.require_participant_role_assignment_provenance()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM control.authority_envelope envelope
  JOIN control.assignment assignment ON assignment.participant_id=envelope.participant_id
   AND assignment.authority_envelope_id=envelope.authority_envelope_id AND assignment.assignment_id=NEW.assignment_id
   AND assignment.principal_id=NEW.membership_id AND assignment.state='ACTIVE'
   AND assignment.last_mutation_operation_id=NEW.operation_id AND assignment.authority_group_id IS NULL
  JOIN control.participant_administration_root root ON root.participant_id=NEW.participant_id
   AND root.privacy_domain_id=NEW.privacy_domain_id AND root.root_id=NEW.root_id
  JOIN control.mutation_candidate candidate ON candidate.participant_id=NEW.participant_id
   AND candidate.privacy_domain_id=NEW.privacy_domain_id AND candidate.mutation_candidate_id=NEW.candidate_id
   AND candidate.consumed_operation_id=NEW.operation_id AND candidate.state='CONSUMED'
   AND candidate.action_intent_id='${onboardingActions.createMember}'
   AND candidate.catalog_operation_id='${onboardingOperations.createAssignment}' AND candidate.resource_id=NEW.assignment_id
  JOIN control.approval_request approval ON approval.participant_id=candidate.participant_id
   AND approval.privacy_domain_id=candidate.privacy_domain_id AND approval.subject_id=candidate.mutation_candidate_id
   AND approval.subject_digest=candidate.candidate_digest AND approval.subject_type='CONFIGURATION_CANDIDATE'
   AND approval.state='APPROVED' AND approval.maker_principal_id=candidate.maker_principal_id
  JOIN control.approval_decision_record decision ON decision.participant_id=approval.participant_id
   AND decision.privacy_domain_id=approval.privacy_domain_id AND decision.approval_request_id=approval.approval_request_id
   AND decision.decision='APPROVE' AND decision.candidate_digest=candidate.candidate_digest
   AND decision.approver_principal_id<>approval.maker_principal_id
  JOIN control.mutation_evidence evidence ON evidence.participant_id=NEW.participant_id
   AND evidence.privacy_domain_id=NEW.privacy_domain_id AND evidence.operation_id=NEW.operation_id
   AND evidence.principal_id=approval.maker_principal_id AND evidence.checker_principal_id=decision.approver_principal_id
   AND evidence.approval_request_id=approval.approval_request_id AND evidence.candidate_digest=candidate.candidate_digest
   AND evidence.action_intent_id=candidate.action_intent_id AND evidence.catalog_operation_id=candidate.catalog_operation_id
   AND evidence.aggregate_type='assignment' AND evidence.aggregate_id=NEW.assignment_id AND evidence.mfa_challenge_id IS NOT NULL
  JOIN control.idempotency_record committed ON committed.participant_id=NEW.participant_id
   AND committed.privacy_domain_id=NEW.privacy_domain_id AND committed.operation_id=NEW.operation_id
   AND committed.principal_id=approval.maker_principal_id AND committed.input_digest=candidate.candidate_digest
   AND committed.terminal_state='COMMITTED'
  JOIN control.outbox_event event ON event.participant_id=NEW.participant_id AND event.privacy_domain_id=NEW.privacy_domain_id
   AND event.aggregate_type='assignment' AND event.aggregate_id=NEW.assignment_id
   AND event.event_type='openpc.assignment.mutation.committed.v1'
   AND event.payload_cbor=evidence.evidence_cbor AND event.payload_digest=evidence.evidence_digest AND event.cose_sign1=evidence.cose_sign1
  WHERE envelope.participant_id=NEW.participant_id AND envelope.authority_envelope_id=NEW.envelope_id
   AND envelope.principal_id=NEW.membership_id AND envelope.representation='LEGACY' AND envelope.state='ACTIVE'
   AND envelope.bootstrap_mandate_id IS NULL AND envelope.last_mutation_operation_id=NEW.operation_id
   AND envelope.maker_principal_id=approval.maker_principal_id AND envelope.checker_principal_id=decision.approver_principal_id
   AND envelope.semantic_digest=sha256(envelope.semantic_cbor) AND octet_length(envelope.cose_sign1)>0
   AND assignment.scope_digest=envelope.semantic_digest
   AND candidate.candidate_document->>'scopeDigest'='sha256:'||encode(envelope.semantic_digest,'hex')
   AND candidate.candidate_document->>'participantId'=NEW.participant_id::text
   AND candidate.candidate_document->>'principalId'=NEW.membership_id::text
   AND candidate.candidate_document->>'authorityEnvelopeId'=NEW.envelope_id::text
   AND candidate.candidate_document->>'assignmentId'=NEW.assignment_id::text
   AND candidate.candidate_document->>'roleId'='urn:openpc:role:'||(NEW.document->>'roleId')
   AND assignment.role_id=candidate.candidate_document->>'roleId'
   AND 'sha256:'||encode(root.semantic_digest,'hex')=NEW.document->>'rootDigest'
   AND NOT EXISTS (SELECT 1 FROM control.participant_role_grant prior
    WHERE prior.participant_id=NEW.participant_id AND prior.envelope_id=NEW.envelope_id)
 ) THEN RAISE EXCEPTION 'PC-AUTH-0002-ROLE-ASSIGNMENT-PROVENANCE'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER participant_role_assignment_authority_provenance AFTER INSERT ON control.participant_role_assignment_authority
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_participant_role_assignment_provenance();

CREATE OR REPLACE FUNCTION openpc.require_distinct_participant_role_grant_origin()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF EXISTS (SELECT 1 FROM control.participant_role_assignment_authority origin
   WHERE origin.participant_id=NEW.participant_id AND origin.envelope_id=NEW.envelope_id) THEN
  RAISE EXCEPTION 'PC-AUTH-0002-ROLE-GRANT-ORIGIN';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER participant_role_grant_distinct_origin BEFORE INSERT ON control.participant_role_grant
 FOR EACH ROW EXECUTE FUNCTION openpc.require_distinct_participant_role_grant_origin();
`;

const marker = " IF selected.representation<>'RECOVERY_V1' THEN";
const participantRoleAssignmentResource = `
 IF selected.representation='LEGACY' AND selected.principal_id=principal AND selected.bootstrap_mandate_id IS NULL
  AND ('urn:openpc:participant:'||participant::text||':administration')=ANY(resources)
  AND resources<@selected.resource_ids AND action=ANY(selected.action_intent_ids)
  AND cardinality(selected.runtime_capability_ids)=0 AND selected.onward_delegation_depth=0
  AND target ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  AND openpc.matches_participant(participant) AND EXISTS (
   SELECT 1 FROM control.participant_role_assignment_authority grant_record
   JOIN control.authority_role role ON role.participant_id=grant_record.participant_id
    AND role.authority_role_id::text=grant_record.document->>'roleId' AND role.state='ACTIVE'
    AND role.row_version::text=grant_record.document->>'roleRevision'
   JOIN control.session session ON session.participant_id=participant AND session.principal_id=principal
   WHERE grant_record.participant_id=participant AND grant_record.envelope_id=selected_envelope
    AND grant_record.membership_id=principal AND session.session_id=authenticated_session AND session.state='ACTIVE'
    AND ((session.context_mode='PARTICIPANT' AND openpc.matches_privacy(session.privacy_domain_id))
      OR (session.context_mode='PLATFORM' AND session.privacy_domain_id IS NULL
        AND action IN ('${onboardingActions.createSession}','${onboardingActions.deleteSession}','ACT-IDENTITY_UPDATE_STEP_UP-V1')
        AND target IN (participant::text,session.session_id::text)))
  ) THEN RETURN true; END IF;
`;
if (!participantRoleGrantResourceSql.includes(marker))
  throw new Error('Missing administration resource owner');
export const participantRoleAssignmentResourceSql = participantRoleGrantResourceSql.replace(
  marker,
  () => participantRoleAssignmentResource + marker,
);

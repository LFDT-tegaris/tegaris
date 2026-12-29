import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.ts';
import { platformRecoveryResourceSql } from './platform-recovery-lease-guards.mjs';

/** Immutable sidecar and committed invitation evidence bind a grant to its root. */
export const participantRoleGrantGuardsSql = `
ALTER TABLE control.participant_role_grant FORCE ROW LEVEL SECURITY;
GRANT SELECT,INSERT ON control.participant_role_grant TO openpc_control_runtime,openpc_control_platform_runtime;
GRANT SELECT ON control.participant_role_grant TO openpc_control_reader,openpc_control_worker,openpc_backup_operator;
GRANT SELECT,INSERT,UPDATE,DELETE ON control.participant_role_grant TO openpc_control_maintenance;

CREATE OR REPLACE FUNCTION openpc.guard_participant_role_grant()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PC-AUTH-0002-ROLE-GRANT-IMMUTABLE'; END IF;
 IF openpc.current_action_intent_id()<>'${onboardingActions.createMember}'
  OR NEW.document->>'participantId' IS DISTINCT FROM NEW.participant_id::text
  OR NEW.document->>'privacyDomainId' IS DISTINCT FROM NEW.privacy_domain_id::text
  OR NEW.document->>'envelopeId' IS DISTINCT FROM NEW.envelope_id::text
  OR NEW.document->>'assignmentId' IS DISTINCT FROM NEW.assignment_id::text
  OR NEW.document->>'invitationId' IS DISTINCT FROM NEW.invitation_id::text
  OR NEW.document->>'rootId' IS DISTINCT FROM NEW.root_id::text
  OR NEW.document->>'principalId' IS DISTINCT FROM NEW.membership_id::text
 THEN RAISE EXCEPTION 'PC-AUTH-0002-ROLE-GRANT-BINDING'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER participant_role_grant_immutable BEFORE INSERT OR UPDATE OR DELETE
 ON control.participant_role_grant FOR EACH ROW EXECUTE FUNCTION openpc.guard_participant_role_grant();

CREATE OR REPLACE FUNCTION openpc.require_participant_role_grant_provenance()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM control.authority_envelope envelope
  JOIN control.assignment assignment ON assignment.participant_id=envelope.participant_id
   AND assignment.authority_envelope_id=envelope.authority_envelope_id AND assignment.assignment_id=NEW.assignment_id
   AND assignment.principal_id=NEW.membership_id AND assignment.state='ACTIVE'
  JOIN control.participant_administration_root root ON root.participant_id=envelope.participant_id AND root.root_id=NEW.root_id
  JOIN control.participant_invitation invitation ON invitation.participant_id=NEW.participant_id
   AND invitation.privacy_domain_id=NEW.privacy_domain_id AND invitation.invitation_id=NEW.invitation_id
   AND invitation.state='ACCEPTED' AND invitation.bootstrap_mandate_id IS NULL
  JOIN control.participant_invitation_acceptance acceptance ON acceptance.participant_id=invitation.participant_id
   AND acceptance.invitation_id=invitation.invitation_id AND acceptance.membership_id=NEW.membership_id
   AND acceptance.operation_id=envelope.last_mutation_operation_id AND acceptance.operation_id=assignment.last_mutation_operation_id
  JOIN control.participant_invitation_token token ON token.participant_id=invitation.participant_id
   AND token.invitation_id=invitation.invitation_id AND token.token_version=acceptance.token_version
  JOIN control.mutation_candidate candidate ON candidate.participant_id=invitation.participant_id
   AND candidate.privacy_domain_id=invitation.privacy_domain_id AND candidate.consumed_operation_id=token.operation_id
   AND candidate.state='CONSUMED' AND candidate.candidate_digest=decode(substring(NEW.document->>'candidateDigest' from 8),'hex')
  JOIN control.approval_request approval ON approval.participant_id=candidate.participant_id
   AND approval.privacy_domain_id=candidate.privacy_domain_id AND approval.subject_id=candidate.mutation_candidate_id
   AND approval.subject_digest=candidate.candidate_digest AND approval.state='APPROVED'
  WHERE envelope.participant_id=NEW.participant_id AND envelope.authority_envelope_id=NEW.envelope_id
   AND envelope.principal_id=NEW.membership_id AND envelope.representation='LEGACY' AND envelope.state='ACTIVE'
   AND envelope.bootstrap_mandate_id IS NULL AND envelope.semantic_digest=sha256(envelope.semantic_cbor)
   AND octet_length(envelope.cose_sign1)>0 AND assignment.scope_digest=envelope.semantic_digest
   AND invitation.intended_role_id::text=NEW.document->>'roleId'
   AND assignment.role_id='urn:openpc:role:'||invitation.intended_role_id::text
   AND root.root_id::text=NEW.document->>'rootId' AND root.privacy_domain_id=NEW.privacy_domain_id
   AND 'sha256:'||encode(root.semantic_digest,'hex')=NEW.document->>'rootDigest'
   AND candidate.candidate_document#>>'{roleSnapshot,roleId}'=NEW.document->>'roleId'
   AND candidate.candidate_document#>>'{roleSnapshot,roleRevision}'=NEW.document->>'roleRevision'
   AND candidate.candidate_document#>'{roleSnapshot,actionIntentIds}'=NEW.document->'actionIntentIds'
   AND candidate.candidate_document#>>'{roleSnapshot,administrationRootId}'=NEW.root_id::text
   AND candidate.candidate_document#>>'{roleSnapshot,administrationRootDigest}'=NEW.document->>'rootDigest'
 ) THEN RAISE EXCEPTION 'PC-AUTH-0002-ROLE-GRANT-PROVENANCE'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER participant_role_grant_provenance AFTER INSERT ON control.participant_role_grant
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_participant_role_grant_provenance();
`;

const marker = " IF selected.representation<>'RECOVERY_V1' THEN";
const participantRoleGrantResource = `
 IF selected.representation='LEGACY' AND selected.principal_id=principal AND selected.bootstrap_mandate_id IS NULL
  AND ('urn:openpc:participant:'||participant::text||':administration')=ANY(resources)
  AND resources<@selected.resource_ids AND action=ANY(selected.action_intent_ids)
  AND cardinality(selected.runtime_capability_ids)=0 AND selected.onward_delegation_depth=0
  AND target ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  AND openpc.matches_participant(participant) AND EXISTS (
   SELECT 1 FROM control.participant_role_grant grant_record
   JOIN control.participant_administration_root root ON root.participant_id=grant_record.participant_id AND root.root_id=grant_record.root_id
   JOIN control.authority_role role ON role.participant_id=grant_record.participant_id
    AND role.authority_role_id::text=grant_record.document->>'roleId' AND role.state='ACTIVE'
    AND role.row_version::text=grant_record.document->>'roleRevision'
   JOIN control.session session ON session.participant_id=participant AND session.principal_id=principal
   WHERE grant_record.participant_id=participant AND grant_record.envelope_id=selected_envelope
    AND grant_record.membership_id=principal AND session.session_id=authenticated_session AND session.state='ACTIVE'
    AND ((session.context_mode='PARTICIPANT' AND openpc.matches_privacy(session.privacy_domain_id))
      OR (session.context_mode='PLATFORM' AND session.privacy_domain_id IS NULL
        AND action IN ('ACT-IDENTITY_CREATE_SESSION-V1','ACT-IDENTITY_DELETE_SESSION-V1','ACT-IDENTITY_UPDATE_STEP_UP-V1')
        AND target IN (participant::text,session.session_id::text)))
  ) THEN RETURN true; END IF;
`;
if (!platformRecoveryResourceSql.includes(marker))
  throw new Error('Missing administration resource owner');
export const participantRoleGrantResourceSql = platformRecoveryResourceSql.replace(
  marker,
  () => participantRoleGrantResource + marker,
);

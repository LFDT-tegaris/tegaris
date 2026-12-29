import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.ts';

/** The root is written only by the confirmed initial-administrator handoff. */
export const participantAdministrationRootGuardsSql = `
ALTER TABLE control.participant_administration_root FORCE ROW LEVEL SECURITY;
GRANT SELECT,INSERT ON control.participant_administration_root TO openpc_control_runtime,openpc_control_platform_runtime;
GRANT SELECT ON control.participant_administration_root TO openpc_control_reader,openpc_control_worker,openpc_backup_operator;
GRANT SELECT,INSERT,UPDATE,DELETE ON control.participant_administration_root TO openpc_control_maintenance;

CREATE OR REPLACE FUNCTION openpc.guard_participant_administration_root()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PC-AUTH-0002-ADMINISTRATION-ROOT-IMMUTABLE'; END IF;
 IF openpc.current_action_intent_id()<>'${onboardingActions.activateParticipant}'
  OR NEW.document->>'rootId' IS DISTINCT FROM NEW.root_id::text
  OR NEW.document->>'participantId' IS DISTINCT FROM NEW.participant_id::text
  OR NEW.document->>'privacyDomainId' IS DISTINCT FROM NEW.privacy_domain_id::text
  OR NEW.document->>'mandateId' IS DISTINCT FROM NEW.mandate_id::text
  OR NOT EXISTS (
   SELECT 1 FROM control.participant_bootstrap_custody custody
   WHERE custody.participant_id=NEW.participant_id AND custody.mandate_id=NEW.mandate_id
    AND custody.state='ACTIVE'
    AND custody.candidate#>>'{administrationRoot,envelopeId}'=NEW.root_id::text
    AND custody.candidate#>>'{administrationRoot,foundationPolicyDigest}'=NEW.document->>'foundationPolicyDigest'
    AND custody.candidate->>'privacyDomainId'=NEW.privacy_domain_id::text
    AND 'sha256:'||encode(custody.candidate_digest,'hex')=NEW.document->>'candidateDigest'
    AND custody.issuance_authority->>'provisioningPolicyDigest'=NEW.document->>'provisioningPolicyDigest'
    AND custody.issuance_authority->>'administratorClass'=NEW.document->>'administratorClass'
    AND custody.issuance_authority->>'administrationModel'=NEW.document->>'administrationModel'
    AND custody.issuance_authority->>'provisioningPolicyValidUntilMs'=NEW.document->>'validUntilMs'
    AND custody.issuance_authority#>>'{platformContext,platformContextId}'=NEW.document->>'platformContextId'
    AND custody.issuance_authority#>>'{platformContext,platformAuthorityEpoch}'=NEW.document->>'platformAuthorityEpoch'
    AND custody.candidate->'actionIntentIds'=NEW.document->'actionIntentIds'
    AND (SELECT count(*) FROM control.participant_bootstrap_invitee invitee
     WHERE invitee.participant_id=custody.participant_id AND invitee.mandate_id=custody.mandate_id AND invitee.state='READY')=2
  ) THEN RAISE EXCEPTION 'PC-AUTH-0002-ADMINISTRATION-ROOT-PROVENANCE'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS participant_administration_root_guard ON control.participant_administration_root;
CREATE TRIGGER participant_administration_root_guard BEFORE INSERT OR UPDATE OR DELETE ON control.participant_administration_root
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_participant_administration_root();
`;

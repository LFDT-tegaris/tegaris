// Security guards for the two administrators named in one approved Participant proposal.
export const participantBootstrapInviteeGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_participant_bootstrap_invitee()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PC-AUTH-0002'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'INVITED' OR NEW.row_version<>1 OR NOT EXISTS (
   SELECT 1 FROM control.participant_bootstrap_custody custody
   JOIN control.participant_invitation invitation ON invitation.participant_id=custody.participant_id
    AND invitation.privacy_domain_id=NEW.privacy_domain_id AND invitation.invitation_id=NEW.invitation_id
   WHERE custody.participant_id=NEW.participant_id AND custody.mandate_id=NEW.mandate_id AND custody.state='ACTIVE'
    AND invitation.bootstrap_mandate_id=custody.mandate_id AND invitation.bootstrap_platform_participant_id=custody.platform_participant_id
    AND invitation.privacy_domain_id::text=custody.candidate->>'privacyDomainId'
    AND invitation.intended_role_id::text=custody.candidate->>'roleId'
    AND invitation.recipient_issuer=custody.candidate->>'recipientIssuer' AND invitation.recipient_audience=custody.candidate->>'recipientAudience'
    AND NEW.invitation_id::text=CASE NEW.position WHEN 1 THEN custody.candidate->>'invitationId' WHEN 2 THEN custody.candidate#>>'{secondAdministrator,invitationId}' END
    AND invitation.recipient_email=CASE NEW.position WHEN 1 THEN custody.candidate->>'recipientEmail' WHEN 2 THEN custody.candidate#>>'{secondAdministrator,recipientEmail}' END
    AND invitation.display_name=CASE NEW.position WHEN 1 THEN custody.candidate->>'displayName' WHEN 2 THEN custody.candidate#>>'{secondAdministrator,displayName}' END
  ) THEN RAISE EXCEPTION 'PC-AUTH-0002-BOOTSTRAP-INVITEE'; END IF;
 ELSE
  IF NEW.row_version<>OLD.row_version+1 OR
    (to_jsonb(NEW)-'state'-'membership_id'-'session_id'-'credential_id'-'challenge_id'-'intent_digest'-'challenge'-'assertion'-'confirmed_at'-'row_version')
      IS DISTINCT FROM (to_jsonb(OLD)-'state'-'membership_id'-'session_id'-'credential_id'-'challenge_id'-'intent_digest'-'challenge'-'assertion'-'confirmed_at'-'row_version') OR
    NOT ((OLD.state='INVITED' AND NEW.state='CLAIM_PENDING') OR
      (OLD.state='CLAIM_PENDING' AND NEW.state='READY' AND NEW.membership_id=OLD.membership_id AND NEW.session_id=OLD.session_id) OR
      (OLD.state='READY' AND NEW.state='ACTIVE' AND
       (to_jsonb(NEW)-'state'-'row_version')=(to_jsonb(OLD)-'state'-'row_version'))) THEN
   RAISE EXCEPTION 'PC-AUTH-0002-BOOTSTRAP-INVITEE-TRANSITION';
  END IF;
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS participant_bootstrap_invitee_lifecycle ON control.participant_bootstrap_invitee;
CREATE TRIGGER participant_bootstrap_invitee_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON control.participant_bootstrap_invitee
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_participant_bootstrap_invitee();

CREATE OR REPLACE FUNCTION openpc.require_initial_administrator_pair()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NEW.state='ACTIVE' AND NOT EXISTS (
  SELECT 1 FROM control.participant_bootstrap_custody custody
  JOIN control.participant participant ON participant.participant_id=custody.participant_id
    AND participant.state='ACTIVE' AND participant.authority_epoch=custody.participant_epoch+1
  JOIN control.participant_bootstrap_invitee first_invitee ON first_invitee.participant_id=custody.participant_id
    AND first_invitee.mandate_id=custody.mandate_id AND first_invitee.position=1 AND first_invitee.state='ACTIVE'
  JOIN control.participant_bootstrap_invitee second_invitee ON second_invitee.participant_id=custody.participant_id
    AND second_invitee.mandate_id=custody.mandate_id AND second_invitee.position=2 AND second_invitee.state='ACTIVE'
  JOIN control.participant_membership first_member ON first_member.participant_id=first_invitee.participant_id AND first_member.membership_id=first_invitee.membership_id
  JOIN control.participant_membership second_member ON second_member.participant_id=second_invitee.participant_id AND second_member.membership_id=second_invitee.membership_id
  JOIN control.principal first_principal ON first_principal.participant_id=first_invitee.participant_id AND first_principal.principal_id=first_invitee.membership_id AND first_principal.state='ACTIVE'
  JOIN control.principal second_principal ON second_principal.participant_id=second_invitee.participant_id AND second_principal.principal_id=second_invitee.membership_id AND second_principal.state='ACTIVE'
  JOIN control.credential first_credential ON first_credential.participant_id=first_invitee.participant_id AND first_credential.credential_id=first_invitee.credential_id AND first_credential.state='ACTIVE' AND first_credential.kind='WEBAUTHN'
  JOIN control.credential second_credential ON second_credential.participant_id=second_invitee.participant_id AND second_credential.credential_id=second_invitee.credential_id AND second_credential.state='ACTIVE' AND second_credential.kind='WEBAUTHN'
  JOIN control.session first_session ON first_session.participant_id=first_invitee.participant_id AND first_session.session_id=first_invitee.session_id AND first_session.state='REVOKED'
  JOIN control.session second_session ON second_session.participant_id=second_invitee.participant_id AND second_session.session_id=second_invitee.session_id AND second_session.state='REVOKED'
  JOIN control.assignment first_assignment ON first_assignment.participant_id=first_invitee.participant_id AND first_assignment.principal_id=first_invitee.membership_id
    AND first_assignment.assignment_id::text=custody.candidate->>'assignmentId' AND first_assignment.authority_envelope_id::text=custody.candidate->>'authorityEnvelopeId'
    AND first_assignment.state='ACTIVE' AND first_assignment.bootstrap_mandate_id=custody.mandate_id
  JOIN control.assignment second_assignment ON second_assignment.participant_id=second_invitee.participant_id AND second_assignment.principal_id=second_invitee.membership_id
    AND second_assignment.assignment_id::text=custody.candidate#>>'{secondAdministrator,assignmentId}'
    AND second_assignment.authority_envelope_id::text=custody.candidate#>>'{secondAdministrator,authorityEnvelopeId}'
    AND second_assignment.state='ACTIVE' AND second_assignment.bootstrap_mandate_id=custody.mandate_id
  JOIN control.participant_invitation first_invitation ON first_invitation.participant_id=first_invitee.participant_id
    AND first_invitation.invitation_id=first_invitee.invitation_id AND first_invitation.state='ACCEPTED'
  JOIN control.participant_invitation second_invitation ON second_invitation.participant_id=second_invitee.participant_id
    AND second_invitation.invitation_id=second_invitee.invitation_id AND second_invitation.state='ACCEPTED'
  JOIN control.mfa_challenge first_challenge ON first_challenge.participant_id=first_invitee.participant_id
    AND first_challenge.mfa_challenge_id=first_invitee.challenge_id AND first_challenge.used_at IS NOT NULL
    AND first_challenge.signer_credential_id=first_invitee.credential_id
  JOIN control.mfa_challenge second_challenge ON second_challenge.participant_id=second_invitee.participant_id
    AND second_challenge.mfa_challenge_id=second_invitee.challenge_id AND second_challenge.used_at IS NOT NULL
    AND second_challenge.signer_credential_id=second_invitee.credential_id
  WHERE custody.participant_id=NEW.participant_id AND custody.mandate_id=NEW.mandate_id AND custody.state='ACCEPTED'
   AND first_member.identity_subject_id<>second_member.identity_subject_id AND first_invitee.membership_id<>second_invitee.membership_id
   AND first_credential.public_key_digest<>second_credential.public_key_digest AND first_invitee.credential_id<>second_invitee.credential_id
   AND first_session.revoked_reason='initial-administrator-handoff' AND second_session.revoked_reason='initial-administrator-handoff'
 ) THEN RAISE EXCEPTION 'PC-AUTH-0002-BOOTSTRAP-PAIR-HANDOFF'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS participant_bootstrap_pair_handoff ON control.participant_bootstrap_invitee;
CREATE CONSTRAINT TRIGGER participant_bootstrap_pair_handoff AFTER INSERT OR UPDATE ON control.participant_bootstrap_invitee
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_initial_administrator_pair();
`;

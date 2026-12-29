/** Security record completeness checks shared by migrations. */
export const completeSecurityRecordGuardSql = `
CREATE OR REPLACE FUNCTION openpc.require_complete_security_record()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
DECLARE row_document jsonb := to_jsonb(NEW);
BEGIN
  IF TG_TABLE_NAME = 'idempotency_record' AND (
    row_document->>'catalog_operation_id' IN ('ID-OP-WEBAUTHN-VERIFY','POL-OP-ACTIVATE')
    AND row_document->>'webauthn_assertion_binding_digest' IS NULL
  ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6021-INCOMPLETE-SECURITY-RECORD', DETAIL = TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  END IF;
  IF TG_TABLE_NAME = 'approval_decision_record' AND (
    row_document->>'approver_principal_epoch' IS NULL
    OR row_document->>'approver_authority_envelope_id' IS NULL
    OR row_document->>'approver_envelope_epoch' IS NULL
    OR row_document->>'approver_assignment_id' IS NULL
    OR row_document->>'signer_credential_id' IS NULL
    OR row_document->>'aggregate_version' IS NULL
    OR row_document->>'candidate_digest' IS NULL OR row_document->>'evidence_cbor' IS NULL
    OR (row_document->>'mfa_challenge_id' IS NOT NULL AND (
      row_document->>'approver_participant_epoch' IS NULL
      OR row_document->>'approver_assignment_row_version' IS NULL
      OR row_document->>'approver_delegation_epoch' IS NULL
    ))
  ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6021-INCOMPLETE-SECURITY-RECORD', DETAIL = TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  END IF;
  IF TG_TABLE_NAME = 'mutation_evidence' AND (
    row_document->>'evidence_role'='IDENTITY_PROOF_INPUT' OR row_document->>'catalog_operation_id'='ID-OP-INVITATION-ACCEPT'
  ) THEN
    IF NOT coalesce((row_document->>'evidence_role'='IDENTITY_PROOF_INPUT'
      AND row_document->>'evidence_format'='IDENTITY_RUNTIME_ASSERTION_3002_2_13'
      AND row_document->>'catalog_operation_id'='ID-OP-INVITATION-ACCEPT'
      AND row_document->>'action_intent_id'='ACT-PARTICIPANT_CREATE_MEMBER-V1'
      AND row_document->>'aggregate_type'='invitation-redemption'
      AND row_document->>'aggregate_version' IS NOT NULL
      AND row_document->>'bound_participant_epoch' IS NOT NULL AND row_document->>'bound_principal_epoch' IS NOT NULL
      AND octet_length((row_document->>'candidate_digest')::bytea)=32
      AND (row_document->>'evidence_digest')::bytea=sha256((row_document->>'evidence_cbor')::bytea)
      AND row_document->>'checker_principal_id' IS NULL AND row_document->>'approval_request_id' IS NULL
      AND row_document->>'mfa_challenge_id' IS NULL AND row_document->>'signer_credential_id' IS NULL
      AND row_document->>'webauthn_assertion_binding_digest' IS NULL
      AND row_document->>'bound_authority_envelope_id' IS NULL AND row_document->>'bound_envelope_epoch' IS NULL
      AND row_document->>'bound_assignment_id' IS NULL),false) THEN
      RAISE EXCEPTION 'DATA-6021-INCOMPLETE-IDENTITY-PROOF';
    END IF;
  ELSIF TG_TABLE_NAME = 'mutation_evidence' AND row_document->>'catalog_operation_id'='ID-OP-PARTICIPANT-FIRST-ADMIN-ACCEPT' THEN
    IF NOT coalesce((row_document->>'evidence_role'='AUTHORIZATION_INPUT'
      AND row_document->>'evidence_format'='IDENTITY_RUNTIME_ASSERTION_3002_2_13'
      AND row_document->>'action_intent_id'='ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1'
      AND row_document->>'aggregate_type'='participant'
      AND row_document->>'aggregate_id'=row_document->>'participant_id'
      AND octet_length((row_document->>'webauthn_assertion_binding_digest')::bytea)=32
      AND (row_document->>'evidence_digest')::bytea=sha256((row_document->>'evidence_cbor')::bytea)
      AND row_document->>'bound_authority_envelope_id' IS NULL AND row_document->>'bound_assignment_id' IS NULL
      AND (EXISTS (
        SELECT 1 FROM control.participant_bootstrap_custody custody
        JOIN control.mfa_challenge challenge ON challenge.participant_id=custody.participant_id
          AND challenge.principal_id=custody.candidate_membership_id AND challenge.session_id=custody.candidate_session_id
          AND challenge.mfa_challenge_id=(row_document->>'mfa_challenge_id')::uuid
          AND challenge.action_intent_id=row_document->>'action_intent_id'
          AND challenge.resource_digest=(row_document->>'candidate_digest')::bytea
          AND challenge.used_at IS NULL AND challenge.consumed_at IS NULL AND challenge.expires_at>clock_timestamp()
        JOIN control.credential credential ON credential.participant_id=custody.participant_id
          AND credential.principal_id=custody.candidate_membership_id AND credential.credential_id=(row_document->>'signer_credential_id')::uuid
          AND credential.kind='WEBAUTHN' AND credential.state='ACTIVE'
        WHERE custody.participant_id=(row_document->>'participant_id')::uuid
          AND custody.candidate_membership_id=(row_document->>'principal_id')::uuid
          AND custody.state='CLAIM_PENDING' AND custody.expires_at>clock_timestamp()
          AND custody.participant_epoch=(row_document->>'bound_participant_epoch')::numeric
          AND custody.participant_epoch=(row_document->>'aggregate_version')::numeric
      ) OR EXISTS (
        SELECT 1 FROM control.participant_bootstrap_custody custody
        JOIN control.participant_bootstrap_invitee invitee ON invitee.participant_id=custody.participant_id
          AND invitee.mandate_id=custody.mandate_id AND invitee.state='READY'
          AND invitee.membership_id=(row_document->>'principal_id')::uuid
          AND invitee.credential_id=(row_document->>'signer_credential_id')::uuid
          AND invitee.challenge_id=(row_document->>'mfa_challenge_id')::uuid
          AND invitee.intent_digest=(row_document->>'candidate_digest')::bytea
        JOIN control.mfa_challenge challenge ON challenge.participant_id=invitee.participant_id
          AND challenge.mfa_challenge_id=invitee.challenge_id AND challenge.principal_id=invitee.membership_id
          AND challenge.session_id=invitee.session_id AND challenge.action_intent_id=row_document->>'action_intent_id'
          AND challenge.resource_digest=invitee.intent_digest AND challenge.signer_credential_id=invitee.credential_id
          AND challenge.used_at IS NOT NULL AND challenge.consumed_at IS NOT NULL
          AND challenge.used_operation_id=(row_document->>'operation_id')::uuid AND challenge.expires_at>clock_timestamp()
        JOIN control.credential credential ON credential.participant_id=invitee.participant_id
          AND credential.principal_id=invitee.membership_id AND credential.credential_id=invitee.credential_id
          AND credential.kind='WEBAUTHN' AND credential.state='ACTIVE'
        JOIN control.principal principal ON principal.participant_id=invitee.participant_id
          AND principal.principal_id=invitee.membership_id AND principal.state='ACTIVE'
          AND principal.authority_epoch=(row_document->>'bound_principal_epoch')::numeric+1
        WHERE custody.participant_id=(row_document->>'participant_id')::uuid
          AND custody.state='ACTIVE' AND custody.expires_at>clock_timestamp()
          AND custody.participant_epoch=(row_document->>'bound_participant_epoch')::numeric
          AND custody.participant_epoch=(row_document->>'aggregate_version')::numeric
          AND (SELECT count(*) FROM control.participant_bootstrap_invitee other
            WHERE other.participant_id=custody.participant_id AND other.mandate_id=custody.mandate_id AND other.state='READY')=2
      ))),false) THEN RAISE EXCEPTION 'DATA-6021-INCOMPLETE-FIRST-ADMIN-CUSTODY'; END IF;
  ELSIF TG_TABLE_NAME = 'mutation_evidence' AND (
    row_document->>'catalog_operation_id' = 'LEGACY'
    OR row_document->>'aggregate_version' IS NULL
    OR row_document->>'bound_authority_envelope_id' IS NULL
    OR row_document->>'bound_envelope_epoch' IS NULL
    OR row_document->>'bound_assignment_id' IS NULL
    OR (row_document->>'catalog_operation_id' IN ('ID-OP-WEBAUTHN-VERIFY','POL-OP-ACTIVATE')
        AND (row_document->>'webauthn_assertion_binding_digest' IS NULL
             OR row_document->>'signer_credential_id' IS NULL))
  ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6021-INCOMPLETE-SECURITY-RECORD', DETAIL = TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  END IF;
  IF TG_TABLE_NAME = 'outbox_event' AND (
    row_document->>'aggregate_type' IN ('webauthn-verification','policy-activation')
    AND row_document->>'webauthn_assertion_binding_digest' IS NULL
  ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6021-INCOMPLETE-SECURITY-RECORD', DETAIL = TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  END IF;
  IF TG_TABLE_NAME = 'credential' AND row_document->>'kind' = 'WEBAUTHN'
     AND row_document->>'state' IN ('ACTIVE','ROTATING')
     AND row_document->>'public_key_spki_der' IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6021-INCOMPLETE-SECURITY-RECORD', DETAIL = TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  END IF;
  RETURN NEW;
END $$;
`;

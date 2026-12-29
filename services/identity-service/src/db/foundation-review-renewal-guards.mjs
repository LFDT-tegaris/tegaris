import { foundationReviewRenewal } from '../../../../packages/security-kernel/src/approval-review.ts';
import {
  onboardingActions,
  onboardingErrors,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.ts';

/** Additional eligibility, never a replacement for common lineage, authority,
 * reservation and no-effect guards in enforce_mutation_resume. */
export const foundationReviewRenewalGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.assert_foundation_review_renewal(n control.mutation_candidate)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE old_attempt control.mutation_candidate; prior control.approval_request;
 f control.foundation_policy; context jsonb; request_hash bytea;
BEGIN
 context:=n.resume_request->'foundationReview';
 IF jsonb_typeof(n.resume_request) IS DISTINCT FROM 'object'
  OR (SELECT count(*) FROM jsonb_object_keys(n.resume_request))<>10
  OR context IS NULL OR jsonb_typeof(context)<>'object'
  OR (SELECT count(*) FROM jsonb_object_keys(context))<>5
  OR context->>'schemaVersion' IS DISTINCT FROM '${foundationReviewRenewal.schemaVersion}'
  OR context->>'cause' IS DISTINCT FROM '${foundationReviewRenewal.cause}'
  OR n.resume_request->>'reason' IS DISTINCT FROM '${foundationReviewRenewal.reason}'
  OR n.resume_request->>'command' IS DISTINCT FROM 'RESUME'
  OR (n.catalog_operation_id,n.action_intent_id,n.resource_type,n.operation_class)
    IS DISTINCT FROM ('${onboardingOperations.createAssignment}','${onboardingActions.createMember}','principal','CREATE')
  OR n.consumed_operation_id IS NOT NULL
 THEN RAISE EXCEPTION '${onboardingErrors.approvalNotAuthorized}'; END IF;
 SELECT * INTO STRICT old_attempt FROM control.mutation_candidate
  WHERE mutation_candidate_id=n.predecessor_candidate_id;
 SELECT * INTO STRICT prior FROM control.approval_request
  WHERE approval_request_id=n.predecessor_approval_id;
 SELECT policy.* INTO STRICT f FROM control.foundation_policy policy
  JOIN control.authority_envelope envelope ON envelope.participant_id=n.participant_id
   AND envelope.authority_envelope_id=n.maker_authority_envelope_id
   AND policy.document->>'platformContextId'=envelope.platform_context_id::text
  WHERE policy.state='ACTIVE' FOR SHARE OF policy;
 IF NOT (f.document->'mutations' @> jsonb_build_array(jsonb_build_array(n.catalog_operation_id,n.action_intent_id)))
  OR NOT (f.document->'approvalActions' ? '${onboardingActions.updateApproval}')
  OR to_timestamp((f.document->>'validFromMs')::numeric/1000)>clock_timestamp()
  OR context->>'foundationPolicyId' IS DISTINCT FROM f.policy_id::text
  OR context->>'foundationPolicyRevision' IS DISTINCT FROM f.document->>'revision'
  OR context->>'foundationPolicyDigest' IS DISTINCT FROM 'sha256:'||encode(f.semantic_digest,'hex')
  OR old_attempt.created_at>=f.activated_at OR n.created_at<f.activated_at
  OR n.expires_at>(n.candidate_document->>'validUntil')::timestamptz
  OR n.expires_at>to_timestamp((f.document->>'validUntilMs')::numeric/1000)
  OR (prior.checker_principal_id IS NOT NULL AND NOT EXISTS(
    SELECT 1 FROM control.principal checker WHERE checker.participant_id=n.participant_id
      AND checker.principal_id=prior.checker_principal_id AND checker.state='ACTIVE'
      AND checker.principal_id<>n.maker_principal_id))
 THEN RAISE EXCEPTION '${onboardingErrors.approvalNotAuthorized}'; END IF;
 PERFORM 1 FROM control.assignment a JOIN control.authority_envelope e
  ON e.participant_id=a.participant_id AND e.authority_envelope_id=a.authority_envelope_id
  WHERE a.participant_id=n.participant_id AND a.assignment_id=n.maker_assignment_id
   AND a.principal_id=n.maker_principal_id AND a.state='ACTIVE' AND e.state='ACTIVE'
   AND a.valid_during @> clock_timestamp() AND n.expires_at<=upper(a.valid_during)
   AND n.expires_at<=e.valid_until;
 IF NOT FOUND THEN RAISE EXCEPTION '${onboardingErrors.approvalNotAuthorized}'; END IF;
 request_hash:=sha256(convert_to(openpc.signing_canonical_json(n.resume_request),'UTF8'));
 PERFORM 1 FROM control.mfa_challenge m
  JOIN control.credential credential ON credential.participant_id=m.participant_id
   AND credential.credential_id=m.signer_credential_id AND credential.principal_id=m.principal_id
   AND credential.credential_epoch=m.signer_credential_epoch AND credential.state='ACTIVE'
   AND credential.kind='WEBAUTHN' AND credential.valid_from<=clock_timestamp()
   AND (credential.valid_until IS NULL OR credential.valid_until>clock_timestamp())
  JOIN control.session s ON s.participant_id=m.participant_id AND s.session_id=m.session_id
   AND s.principal_id=m.principal_id AND s.state='ACTIVE' AND s.session_epoch=n.maker_session_epoch
   AND s.idle_expires_at>clock_timestamp() AND s.absolute_expires_at>clock_timestamp()
  JOIN control.mutation_evidence v ON v.participant_id=m.participant_id AND v.mfa_challenge_id=m.mfa_challenge_id
   AND v.privacy_domain_id=n.privacy_domain_id AND v.principal_id=n.maker_principal_id
   AND v.signer_credential_id=credential.credential_id AND v.catalog_operation_id='ID-OP-WEBAUTHN-VERIFY'
   AND v.action_intent_id='ACT-IDENTITY_UPDATE_STEP_UP-V1' AND v.evidence_digest=sha256(v.evidence_cbor)
   AND v.bound_participant_epoch=n.maker_participant_epoch AND v.bound_principal_epoch=n.maker_principal_epoch
   AND v.bound_authority_envelope_id=n.maker_authority_envelope_id AND v.bound_envelope_epoch=n.maker_authority_epoch
   AND v.bound_assignment_id=n.maker_assignment_id AND v.webauthn_assertion_binding_digest IS NOT NULL
  JOIN control.idempotency_record committed ON committed.participant_id=v.participant_id
   AND committed.privacy_domain_id=v.privacy_domain_id AND committed.operation_id=v.operation_id
   AND committed.terminal_state='COMMITTED' AND committed.input_digest=v.candidate_digest
   AND committed.webauthn_assertion_binding_digest=v.webauthn_assertion_binding_digest
  WHERE m.participant_id=n.participant_id AND m.principal_id=n.maker_principal_id
   AND m.session_id=n.maker_session_id AND m.action_intent_id='${onboardingActions.updateApproval}'
   AND m.resource_id=prior.approval_request_id::text AND m.resource_digest=request_hash
   AND m.consumed_at>=f.activated_at AND m.expires_at>clock_timestamp()
   AND CASE WHEN n.state='PROPOSED' THEN (m.used_at IS NULL OR m.used_operation_id=n.resume_operation_id)
    ELSE m.used_at IS NOT NULL AND m.used_operation_id=n.resume_operation_id END
   AND CASE WHEN s.step_up_mfa_challenge_id IS NULL THEN m.consumed_at>clock_timestamp()-interval '5 minutes'
    ELSE s.step_up_mfa_challenge_id=m.mfa_challenge_id
      AND openpc.session_step_up_valid_until(m.participant_id,m.session_id,m.principal_id)>clock_timestamp() END;
 IF NOT FOUND THEN RAISE EXCEPTION '${onboardingErrors.approvalNotAuthorized}'; END IF;
 PERFORM openpc.assert_mutation_resume_no_effect(old_attempt.mutation_candidate_id);
END $$;
`;

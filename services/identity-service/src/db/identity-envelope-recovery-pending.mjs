/** Facts about one consumed preparation. This never acknowledges a target,
 * commits a Root, renews an approval or grants signing/ordinary authority. */
export const identityEnvelopeRecoveryPendingSql = `
CREATE OR REPLACE FUNCTION openpc.identity_envelope_recovery_pending_source_current(
 p_participant uuid,p_privacy uuid,p_platform uuid,p_pin jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,control SET row_security=on AS $$
 SELECT openpc.matches_participant(p_participant) AND openpc.matches_privacy(p_privacy)
 AND CASE WHEN p_pin IS NULL THEN NOT EXISTS(
  SELECT 1 FROM control.platform_scope_replacement r
   WHERE r.platform_context_id=p_platform AND r.state='WITHDRAWING')
 ELSE jsonb_typeof(p_pin)='object'
  AND (SELECT count(*) FROM jsonb_object_keys(p_pin))=4
  AND EXISTS(SELECT 1 FROM control.platform_scope_replacement r
   JOIN control.platform_context root ON root.platform_context_id=r.platform_context_id
    AND root.owner_participant_id=r.participant_id AND root.state='ACTIVE'
    AND root.authority_epoch=r.predecessor_epoch AND root.row_version=r.expected_root_revision
   JOIN control.mutation_candidate c ON c.participant_id=r.participant_id
    AND c.privacy_domain_id=r.privacy_domain_id AND c.mutation_candidate_id=r.prepare_candidate_id
    AND c.resource_id=r.replacement_id AND c.state='CONSUMED'
    AND c.catalog_operation_id='ID-OP-PLATFORM-SCOPE-PREPARE'
    AND c.action_intent_id='ACT-PARTICIPANTS_UPDATE_RESOURCE-V1'
    AND c.expected_revision=0 AND c.consumed_operation_id=r.prepare_operation_id
    AND c.candidate_document=r.candidate AND c.candidate_digest=r.candidate_digest
   JOIN control.approval_request a ON a.participant_id=c.participant_id
    AND a.privacy_domain_id=c.privacy_domain_id AND a.approval_request_id=r.prepare_approval_id
    AND a.subject_type='CONFIGURATION_CANDIDATE' AND a.subject_id=c.mutation_candidate_id
    AND a.subject_digest=c.candidate_digest AND a.subject_version=c.expected_revision
    AND a.action_intent_id=c.action_intent_id AND a.state='APPROVED'
    AND a.maker_principal_id=c.maker_principal_id AND a.checker_principal_id<>a.maker_principal_id
   WHERE r.participant_id=p_participant AND r.privacy_domain_id=p_privacy
    AND r.platform_context_id=p_platform AND r.state='WITHDRAWING' AND r.row_version=1
    AND r.replacement_id::text=p_pin->>'replacementId'
    AND r.prepare_approval_id::text=p_pin->>'preparationApprovalId'
    AND r.prepare_operation_id::text=p_pin->>'preparationOperationId'
    AND 'sha256:'||encode(r.candidate_digest,'hex')=p_pin->>'preparationDigest'
    AND r.candidate_digest=sha256(convert_to(openpc.signing_canonical_json(r.candidate),'UTF8'))
    AND NOT EXISTS(SELECT 1 FROM control.platform_scope_replacement other
     WHERE other.platform_context_id=p_platform AND other.state='WITHDRAWING'
      AND other.replacement_id<>r.replacement_id)) END;
$$;
ALTER FUNCTION openpc.identity_envelope_recovery_pending_source_current(uuid,uuid,uuid,jsonb)
 OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.identity_envelope_recovery_pending_source_current(uuid,uuid,uuid,jsonb) FROM PUBLIC;
`;

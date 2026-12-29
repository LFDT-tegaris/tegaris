import { configurationMutationOperation } from '../../../../../packages/security-kernel/src/configuration-operations.ts';
import { configurationErrorCodes } from '../persistence/types.ts';
import { ptvRecipientPolicyValidationSql } from './recipient-guards.mjs';
const operation = configurationMutationOperation('CFG-OP-CREATE-METHOD-POLICY');
if (!operation) throw new Error('Method creation operation unavailable');

/** PTV audience policy cannot be edited after publication or attached to an
 * unapproved method by a direct runtime-role SQL insert. */
export const ptvReceiverGuardsSql = `
${ptvRecipientPolicyValidationSql}
CREATE OR REPLACE FUNCTION openpc.guard_ptv_receiver_rule() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE matched_roles integer;
BEGIN
 -- The retired column is storage history, never an audience declaration.
 IF NEW.ptv_receiver_rule IS NOT NULL THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-RECIPIENT-POLICY'; END IF;
 IF TG_OP='UPDATE' AND (OLD.ptv_recipient_policy IS NOT NULL OR NEW.ptv_recipient_policy IS NOT NULL) THEN
  IF (NEW.ptv_receiver_rule,NEW.ptv_recipient_policy,NEW.participant_id,NEW.privacy_domain_id,NEW.runtime_binding_id,NEW.abi_artifact_id,
    NEW.canonical_signature,NEW.selector,NEW.effect) IS DISTINCT FROM
    (OLD.ptv_receiver_rule,OLD.ptv_recipient_policy,OLD.participant_id,OLD.privacy_domain_id,OLD.runtime_binding_id,OLD.abi_artifact_id,
    OLD.canonical_signature,OLD.selector,OLD.effect)
  THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-IMMUTABLE-PTV'; END IF;
  RETURN NEW;
 END IF;
 IF NEW.ptv_recipient_policy IS NULL THEN RETURN NEW; END IF;
 IF NEW.effect<>'WRITE' OR openpc.ptv_recipient_policy_valid(NEW.ptv_recipient_policy,NEW.participant_id) IS DISTINCT FROM true
 THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-RECIPIENT-POLICY'; END IF;
 PERFORM openpc.assert_request_context(true);
 PERFORM 1 FROM control.contract_runtime_binding
  WHERE participant_id=NEW.participant_id AND privacy_domain_id=NEW.privacy_domain_id
   AND runtime_binding_id=NEW.runtime_binding_id AND abi_artifact_id=NEW.abi_artifact_id AND state='BOUND' FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-RECIPIENT-POLICY'; END IF;
 PERFORM 1 FROM control.authority_role role WHERE participant_id=NEW.participant_id AND role_class='RUNTIME' AND state='ACTIVE'
  AND role_id IN (SELECT jsonb_array_elements_text(NEW.ptv_recipient_policy->'requiredRoles')) ORDER BY authority_role_id FOR SHARE;
 GET DIAGNOSTICS matched_roles=ROW_COUNT;
 IF matched_roles<>jsonb_array_length(NEW.ptv_recipient_policy->'requiredRoles')
 THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-RECIPIENT-ROLES'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS ptv_receiver_rule ON control.contract_method_policy;
CREATE TRIGGER ptv_receiver_rule BEFORE INSERT OR UPDATE ON control.contract_method_policy
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_ptv_receiver_rule();

CREATE OR REPLACE FUNCTION openpc.require_ptv_receiver_origin() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.ptv_recipient_policy IS NULL THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.mutation_candidate candidate
  JOIN control.mutation_evidence evidence ON evidence.participant_id=candidate.participant_id
   AND evidence.privacy_domain_id=candidate.privacy_domain_id AND evidence.operation_id=candidate.consumed_operation_id
   AND evidence.candidate_digest=candidate.candidate_digest AND evidence.catalog_operation_id=candidate.catalog_operation_id
   AND evidence.aggregate_id=NEW.contract_method_policy_id AND evidence.aggregate_version=1
   AND evidence.principal_id=candidate.maker_principal_id AND evidence.checker_principal_id<>evidence.principal_id
   AND evidence.mfa_challenge_id IS NOT NULL AND evidence.webauthn_assertion_binding_digest IS NOT NULL
  JOIN control.idempotency_record committed ON committed.participant_id=candidate.participant_id
   AND committed.privacy_domain_id=candidate.privacy_domain_id AND committed.operation_id=candidate.consumed_operation_id
   AND committed.input_digest=candidate.candidate_digest AND committed.terminal_state='COMMITTED'
   AND committed.catalog_operation_id=candidate.catalog_operation_id AND committed.expected_aggregate_version=0 AND committed.result_aggregate_version=1
  JOIN control.approval_request approval ON approval.participant_id=candidate.participant_id
   AND approval.privacy_domain_id=candidate.privacy_domain_id AND approval.subject_id=candidate.mutation_candidate_id
   AND approval.subject_type='CONFIGURATION_CANDIDATE' AND approval.subject_digest=candidate.candidate_digest
   AND approval.approval_request_id=evidence.approval_request_id AND approval.state='APPROVED'
  JOIN control.approval_decision_record decision ON decision.participant_id=approval.participant_id
   AND decision.privacy_domain_id=approval.privacy_domain_id AND decision.approval_request_id=approval.approval_request_id
   AND decision.decision='APPROVE' AND decision.approver_principal_id=evidence.checker_principal_id
   AND decision.candidate_digest=candidate.candidate_digest AND decision.evidence_cbor=evidence.evidence_cbor AND decision.cose_sign1=evidence.cose_sign1
  WHERE candidate.participant_id=NEW.participant_id AND candidate.privacy_domain_id=NEW.privacy_domain_id
   AND candidate.resource_id=NEW.contract_method_policy_id AND candidate.state='CONSUMED' AND candidate.expected_revision=0
   AND candidate.consumed_operation_id=openpc.current_operation_id() AND candidate.catalog_operation_id='${operation.catalogOperationId}'
   AND candidate.action_intent_id='${operation.actionIntentId}'
   AND candidate.candidate_document->'ptvRecipientPolicy'=NEW.ptv_recipient_policy
   AND candidate.candidate_document->'ptvFactAdmissionProfile'=NEW.ptv_fact_admission_profile
   AND candidate.candidate_document->>'runtimeBindingId'='urn:openpc:resource:'||NEW.runtime_binding_id::text
   AND candidate.candidate_document->>'abiArtifactId'='urn:openpc:resource:'||NEW.abi_artifact_id::text
   AND candidate.candidate_document->>'canonicalSignature'=NEW.canonical_signature AND candidate.candidate_document->>'selector'=NEW.selector)
 THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-PTV-ORIGIN'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS ptv_receiver_origin ON control.contract_method_policy;
CREATE CONSTRAINT TRIGGER ptv_receiver_origin AFTER INSERT ON control.contract_method_policy
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_ptv_receiver_origin();
REVOKE ALL ON FUNCTION openpc.guard_ptv_receiver_rule(),openpc.require_ptv_receiver_origin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.guard_ptv_receiver_rule(),openpc.require_ptv_receiver_origin() TO openpc_control_runtime,openpc_control_platform_runtime;
`;

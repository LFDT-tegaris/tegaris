/** Database guards complement the ceremony's signature verification. */
export const foundationPolicyGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_foundation_policy()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PC-AUTH-0002-FOUNDATION-POLICY'; END IF;
 IF TG_OP='INSERT' THEN
  IF current_user='openpc_platform_initial_runtime' AND NEW.state='ACTIVE'
   AND NEW.activated_at IS NOT NULL AND NEW.superseded_at IS NULL
   AND openpc.current_action_intent_id()='ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1'
   AND EXISTS (SELECT 1 FROM control.foundation_policy previous
     WHERE previous.participant_id=NEW.participant_id AND previous.installation_id=NEW.installation_id
      AND previous.state='SUPERSEDED' AND previous.superseded_at=NEW.activated_at
      AND openpc.approved_foundation_policy_successor(previous.policy_id,NEW.document))
  THEN RETURN NEW; END IF;
  IF NEW.state<>'PENDING' OR NEW.activated_at IS NOT NULL OR NOT EXISTS (
   SELECT 1 FROM control.platform_initial_installation i WHERE i.installation_id=NEW.installation_id
    AND i.participant_id=NEW.participant_id AND i.state='PREPARING'
  ) THEN RAISE EXCEPTION 'PC-AUTH-0002-FOUNDATION-POLICY'; END IF;
  RETURN NEW;
 END IF;
 IF current_user='openpc_platform_initial_runtime' AND OLD.state='ACTIVE' AND NEW.state='SUPERSEDED'
  AND openpc.current_action_intent_id()='ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1'
  AND NEW.superseded_at IS NOT NULL
  AND (to_jsonb(NEW)-'state'-'superseded_at') IS NOT DISTINCT FROM (to_jsonb(OLD)-'state'-'superseded_at')
  AND openpc.approved_foundation_policy_successor(OLD.policy_id,NULL)
 THEN RETURN NEW; END IF;
 IF current_user<>'openpc_platform_initial_runtime' OR OLD.state<>'PENDING' OR NEW.state<>'ACTIVE'
  OR NEW.activated_at IS NULL OR (to_jsonb(NEW)-'state'-'activated_at') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'activated_at')
  OR (SELECT count(DISTINCT confirmation.principal_id) FROM control.platform_initial_confirmation confirmation
      JOIN control.platform_initial_operator operator ON operator.installation_id=confirmation.installation_id
       AND operator.participant_id=confirmation.participant_id AND operator.principal_id=confirmation.principal_id
       AND operator.credential_id=confirmation.credential_id AND operator.state='ENROLLED'
      JOIN control.principal principal ON principal.participant_id=confirmation.participant_id
       AND principal.principal_id=confirmation.principal_id AND principal.state='ACTIVE' AND principal.kind='PLATFORM_OPERATOR'
      JOIN control.credential credential ON credential.participant_id=confirmation.participant_id
       AND credential.principal_id=confirmation.principal_id AND credential.credential_id=confirmation.credential_id
       AND credential.kind='WEBAUTHN' AND credential.state='ACTIVE' AND credential.valid_from<=clock_timestamp()
       AND (credential.valid_until IS NULL OR credential.valid_until>clock_timestamp())
      JOIN control.mfa_challenge challenge ON challenge.participant_id=confirmation.participant_id
       AND challenge.mfa_challenge_id=confirmation.challenge_id AND challenge.principal_id=confirmation.principal_id
       AND challenge.signer_credential_id=confirmation.credential_id AND challenge.resource_digest=confirmation.intent_digest
       AND challenge.challenge_digest=sha256(convert_to(confirmation.challenge,'UTF8'))
       AND challenge.action_intent_id='ACT-IDENTITY_UPDATE_STEP_UP-V1' AND challenge.consumed_at IS NOT NULL
       AND challenge.consumed_at<=challenge.expires_at
      WHERE confirmation.installation_id=OLD.installation_id
       AND confirmation.participant_id=OLD.participant_id AND confirmation.intent_digest=OLD.semantic_digest
       AND confirmation.created_at>clock_timestamp()-interval '5 minutes')<>2
 THEN RAISE EXCEPTION 'PC-AUTH-0002-FOUNDATION-POLICY'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS foundation_policy_guard ON control.foundation_policy;
CREATE TRIGGER foundation_policy_guard BEFORE INSERT OR UPDATE OR DELETE ON control.foundation_policy
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_foundation_policy();

CREATE OR REPLACE FUNCTION openpc.guard_foundation_policy_confirmation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP<>'INSERT' OR current_user<>'openpc_platform_initial_runtime' OR NOT EXISTS (
  SELECT 1 FROM control.foundation_policy policy
   JOIN control.platform_initial_operator operator ON operator.installation_id=policy.installation_id
    AND operator.participant_id=policy.participant_id AND operator.principal_id=NEW.principal_id
    AND operator.credential_id=NEW.credential_id AND operator.state='ENROLLED'
   JOIN control.mfa_challenge challenge ON challenge.participant_id=NEW.participant_id
    AND challenge.mfa_challenge_id=NEW.challenge_id AND challenge.principal_id=NEW.principal_id
    AND challenge.signer_credential_id=NEW.credential_id AND challenge.resource_digest=policy.semantic_digest
    AND challenge.challenge_digest=sha256(convert_to(NEW.challenge,'UTF8'))
    AND challenge.action_intent_id='ACT-IDENTITY_UPDATE_STEP_UP-V1' AND challenge.consumed_at IS NOT NULL
    AND challenge.consumed_at<=challenge.expires_at
   JOIN control.session session ON session.participant_id=challenge.participant_id
    AND session.session_id=challenge.session_id AND session.principal_id=challenge.principal_id
    AND session.context_mode='PLATFORM' AND session.state='ACTIVE'
    AND session.idle_expires_at>clock_timestamp() AND session.absolute_expires_at>clock_timestamp()
   WHERE policy.policy_id=NEW.policy_id AND policy.installation_id=NEW.installation_id
    AND policy.participant_id=NEW.participant_id AND policy.state='PENDING' AND NEW.intent_digest=policy.semantic_digest
 ) THEN RAISE EXCEPTION 'PC-AUTH-0002-FOUNDATION-CONFIRMATION'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS foundation_policy_confirmation_guard ON control.foundation_policy_confirmation;
CREATE TRIGGER foundation_policy_confirmation_guard BEFORE INSERT OR UPDATE OR DELETE ON control.foundation_policy_confirmation
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_foundation_policy_confirmation();
`;

/** Restrict policy replacement to the exact, independently approved stored proposal. */
export const foundationPolicySuccessorGuardsSql = `
GRANT SELECT ON control.mutation_candidate,control.approval_request,control.approval_decision_record TO openpc_platform_initial_runtime;
GRANT EXECUTE ON FUNCTION openpc.matches_privacy(uuid),openpc.current_action_intent_id() TO openpc_platform_initial_runtime;
GRANT EXECUTE ON FUNCTION openpc.signing_canonical_json(jsonb) TO openpc_platform_initial_runtime;
GRANT EXECUTE ON FUNCTION openpc.current_privacy_domain_id() TO openpc_platform_initial_runtime;
CREATE POLICY foundation_policy_candidate_read ON control.mutation_candidate FOR SELECT TO openpc_platform_initial_runtime
 USING (openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id()='ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1'
  AND catalog_operation_id='ID-OP-PLATFORM-CONTROL-POLICY-UPDATE');
CREATE POLICY foundation_policy_approval_read ON control.approval_request FOR SELECT TO openpc_platform_initial_runtime
 USING (openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id()='ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1'
  AND action_intent_id='ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1');
CREATE POLICY foundation_policy_decision_read ON control.approval_decision_record FOR SELECT TO openpc_platform_initial_runtime
 USING (openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id()='ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1');
CREATE OR REPLACE FUNCTION openpc.approved_foundation_policy_successor(p_policy uuid,p_document jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,control,openpc AS $$
 SELECT EXISTS (
  SELECT 1 FROM control.foundation_policy prior
  JOIN control.mutation_candidate candidate ON candidate.participant_id=prior.participant_id
   AND candidate.resource_id=prior.policy_id AND candidate.state='APPROVED'
   AND candidate.expires_at>clock_timestamp()
   AND candidate.action_intent_id='ACT-PLATFORM_CONTROL_POLICY_UPDATE_RESOURCE-V1'
   AND candidate.catalog_operation_id='ID-OP-PLATFORM-CONTROL-POLICY-UPDATE'
   AND candidate.resource_type='platform-control-policy' AND candidate.operation_class='UPDATE'
   AND candidate.expected_revision::text=prior.document->>'revision'
   AND candidate.candidate_document->>'predecessorDigest'='sha256:'||encode(prior.semantic_digest,'hex')
   AND candidate.candidate_digest=sha256(convert_to(openpc.signing_canonical_json(candidate.candidate_document),'UTF8'))
   AND NOT EXISTS (SELECT 1 FROM control.mutation_candidate successor
     WHERE successor.participant_id=candidate.participant_id AND successor.privacy_domain_id=candidate.privacy_domain_id
      AND successor.predecessor_candidate_id=candidate.mutation_candidate_id)
  JOIN control.approval_request approval ON approval.participant_id=candidate.participant_id
   AND approval.privacy_domain_id=candidate.privacy_domain_id AND approval.subject_type='CONFIGURATION_CANDIDATE'
   AND approval.subject_id=candidate.mutation_candidate_id AND approval.subject_digest=candidate.candidate_digest
   AND approval.subject_version=candidate.expected_revision AND approval.action_intent_id=candidate.action_intent_id
   AND approval.maker_principal_id=candidate.maker_principal_id AND approval.state='APPROVED'
   AND approval.expires_at>clock_timestamp()
  JOIN control.approval_decision_record decision ON decision.participant_id=approval.participant_id
   AND decision.privacy_domain_id=approval.privacy_domain_id AND decision.approval_request_id=approval.approval_request_id
   AND decision.decision='APPROVE' AND decision.approver_principal_id<>approval.maker_principal_id
   AND decision.candidate_digest=candidate.candidate_digest AND decision.aggregate_version=candidate.expected_revision
  WHERE prior.policy_id=p_policy AND (p_document IS NULL OR candidate.candidate_document=p_document)
 );
$$;
GRANT EXECUTE ON FUNCTION openpc.approved_foundation_policy_successor(uuid,jsonb) TO openpc_platform_initial_runtime;
GRANT INSERT ON control.foundation_policy TO openpc_platform_initial_runtime;
CREATE OR REPLACE FUNCTION openpc.require_foundation_policy_successor()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NEW.state='SUPERSEDED' AND OLD.state='ACTIVE' AND NOT EXISTS (
  SELECT 1 FROM control.foundation_policy successor
   WHERE successor.participant_id=NEW.participant_id AND successor.installation_id=NEW.installation_id
    AND successor.state='ACTIVE' AND successor.activated_at=NEW.superseded_at
    AND successor.document->>'predecessorDigest'='sha256:'||encode(NEW.semantic_digest,'hex')
 ) THEN RAISE EXCEPTION 'PC-AUTH-0002-FOUNDATION-POLICY-SUCCESSOR'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS foundation_policy_successor_required ON control.foundation_policy;
CREATE CONSTRAINT TRIGGER foundation_policy_successor_required AFTER UPDATE ON control.foundation_policy
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_foundation_policy_successor();
`;

export const foundationPolicyGrantsSql = `
ALTER TABLE control.foundation_policy FORCE ROW LEVEL SECURITY;
ALTER TABLE control.foundation_policy_confirmation FORCE ROW LEVEL SECURITY;
GRANT SELECT ON control.foundation_policy TO openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;
GRANT SELECT,UPDATE ON control.foundation_policy TO openpc_platform_initial_runtime;
GRANT SELECT,INSERT ON control.foundation_policy_confirmation TO openpc_platform_initial_runtime;
GRANT SELECT(participant_id,principal_id,state,kind) ON control.principal TO openpc_platform_initial_runtime;
GRANT SELECT(participant_id,principal_id,credential_id,kind,state,valid_from,valid_until) ON control.credential TO openpc_platform_initial_runtime;
GRANT SELECT(participant_id,session_id,principal_id,context_mode,state,idle_expires_at,absolute_expires_at) ON control.session TO openpc_platform_initial_runtime;
CREATE POLICY foundation_ceremony_principal_read ON control.principal FOR SELECT TO openpc_platform_initial_runtime USING (openpc.matches_participant(participant_id));
CREATE POLICY foundation_ceremony_credential_read ON control.credential FOR SELECT TO openpc_platform_initial_runtime USING (openpc.matches_participant(participant_id));
CREATE POLICY foundation_ceremony_session_read ON control.session FOR SELECT TO openpc_platform_initial_runtime USING (openpc.matches_participant(participant_id));
`;

/** Identity may ask whether its locked predecessor has settled. Only Fleet's
 * existing signed disposition and durable native ACK can establish that fact. */
export const runtimeCredentialRotationReadinessSql = `
CREATE POLICY runtime_rotation_predecessor_read ON control.credential FOR SELECT TO openpc_control_owner
 USING(openpc.matches_participant(participant_id) AND kind='WORKLOAD_MTLS'
  AND openpc.current_action_intent_id()='ACT-PARTICIPANTS_UPDATE_RESOURCE-V1');
CREATE POLICY runtime_rotation_target_read ON control.runtime_target FOR SELECT TO openpc_control_owner
 USING(openpc.matches_participant(participant_id)
  AND openpc.current_action_intent_id()='ACT-PARTICIPANTS_UPDATE_RESOURCE-V1');

CREATE OR REPLACE FUNCTION openpc.runtime_credential_rotation_ready(predecessor uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE pid uuid; privacy uuid; c control.credential; t control.runtime_target; target uuid;
        head control.runtime_target_disposition_admission;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF session_user<>'openpc_identity_runtime'
  OR openpc.current_action_intent_id()<>'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1'
 THEN RAISE EXCEPTION 'PC-AUTH-0005'; END IF;
 pid:=openpc.current_participant_id(); privacy:=openpc.current_privacy_domain_id();
 SELECT * INTO c FROM control.credential
  WHERE participant_id=pid AND credential_id=predecessor AND kind='WORKLOAD_MTLS' AND state='ACTIVE';
 IF NOT FOUND THEN RETURN false; END IF;
 IF c.audience !~ '^urn:openpc:workload:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
 THEN RETURN true; END IF;
 target:=substring(c.audience from 21)::uuid;
 SELECT * INTO t FROM control.runtime_target
  WHERE participant_id=pid AND runtime_target_id=target AND requires_authenticated_discovery;
 IF NOT FOUND THEN RETURN true; END IF;
 IF t.privacy_domain_id IS DISTINCT FROM privacy
  OR NOT pg_try_advisory_xact_lock_shared(hashtextextended(
   'runtime-target-disposition:'||pid::text||':'||privacy::text||':'||target::text,0))
 THEN RETURN false; END IF;
 PERFORM openpc.assert_runtime_target_disposition_owner();
 SELECT * INTO head FROM control.runtime_target_disposition_admission
  WHERE participant_id=pid AND privacy_domain_id=privacy AND runtime_target_id=target
  ORDER BY revision DESC LIMIT 1;
 IF NOT FOUND THEN RETURN t.active_generation_digest IS NULL; END IF;
 IF head.binding->>'action' NOT IN ('ConfirmActivation','Restore')
  OR head.binding#>>'{target,credential_id}' IS DISTINCT FROM c.credential_id::text
  OR head.binding#>>'{target,credential_epoch}' IS DISTINCT FROM c.credential_epoch::text
  OR head.binding#>>'{target,principal_id}' IS DISTINCT FROM c.principal_id::text
  OR head.binding#>>'{target,certificate_digest}' IS DISTINCT FROM encode(c.secret_fingerprint,'hex')
 THEN RETURN false; END IF;
 RETURN EXISTS(SELECT 1 FROM control.runtime_target_disposition_delivery d
  JOIN control.runtime_target_disposition_acknowledgement a
    USING(participant_id,privacy_domain_id,runtime_target_id,delivery_digest)
  WHERE d.participant_id=pid AND d.privacy_domain_id=privacy AND d.runtime_target_id=target
   AND d.revision=head.revision
   AND d.claims=head.binding||jsonb_build_object('committed_admission_digest',substring(head.admission_digest from 8))
   AND d.delivery_digest='sha256:'||encode(sha256(d.signed_delivery),'hex')
   AND a.claims->'target'=head.binding->'target'
   AND a.claims->>'disposition_revision'=head.revision::text
   AND a.claims->>'installed_state'=CASE head.binding->>'action'
    WHEN 'ConfirmActivation' THEN 'ActivationConfirmed' ELSE 'SuspensionCleared' END
   AND a.acknowledgement_digest='sha256:'||encode(sha256(a.signed_acknowledgement),'hex'));
END $$;
ALTER FUNCTION openpc.runtime_credential_rotation_ready(uuid) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.runtime_credential_rotation_ready(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_credential_rotation_ready(uuid) TO openpc_identity_runtime;
`;

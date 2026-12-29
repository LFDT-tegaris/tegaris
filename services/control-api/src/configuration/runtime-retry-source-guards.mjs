/** Historical refresh custody for an unstarted configuration retry. The API
 * receives only a scoped boolean; native admission still verifies signatures,
 * lineage, the installed journal and current authority before any effect. */
export const runtimeRetryRefreshSourceSql = `
CREATE OR REPLACE FUNCTION openpc.runtime_retry_refresh_source_matches(
 target uuid,predecessor text,policy_digest text,xds_digest text,expected_source jsonb)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id() NOT IN
   ('ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1','ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1')
  OR current_setting('transaction_isolation')<>'serializable'
  OR target IS NULL OR predecessor IS NULL OR policy_digest IS NULL OR xds_digest IS NULL
  OR jsonb_typeof(expected_source) IS DISTINCT FROM 'object'
 THEN RETURN false; END IF;
 -- These immutable observations were admitted by the native refresh owner.
 -- Expiry is deliberately not current authority: this proves a historical
 -- predecessor link while the acknowledged withdrawal continues to deny use.
 RETURN EXISTS(SELECT 1 FROM control.runtime_data_refresh_observation r
  WHERE r.participant_id=openpc.current_participant_id()
   AND r.privacy_domain_id=openpc.current_privacy_domain_id()
   AND r.runtime_target_id=target AND r.capsule_digest=predecessor
   AND r.xds_version_digest=xds_digest
   AND r.original_work_id::text=expected_source->>'original_work_id'
   AND r.source_proof->'source'=expected_source
   AND 'sha256:'||(r.source_proof->>'policyGenerationDigest')=policy_digest
   AND 'sha256:'||(r.source_proof->>'capsuleDigest')=r.capsule_digest
   AND r.source_proof->>'originalReceiptDigest'=encode(sha256(r.activation_receipt),'hex')
   AND r.source_proof->>'originalTokenDigest'=encode(sha256(r.activation_token),'hex'));
END $$;
ALTER FUNCTION openpc.runtime_retry_refresh_source_matches(uuid,text,text,text,jsonb) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.runtime_retry_refresh_source_matches(uuid,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_retry_refresh_source_matches(uuid,text,text,text,jsonb) TO openpc_control_runtime;
DROP POLICY IF EXISTS runtime_retry_refresh_source_read ON control.runtime_data_refresh_observation;
CREATE POLICY runtime_retry_refresh_source_read ON control.runtime_data_refresh_observation
 FOR SELECT TO openpc_control_owner USING(openpc.matches_participant(participant_id)
  AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id() IN
   ('ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1','ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'));
`;

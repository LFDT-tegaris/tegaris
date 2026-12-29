/** Closed policy applicability. It is not an authenticated actor, credential
 * or authority grant, and is supplied by the native signed-configuration owner. */
export const policyActorScopeProofFieldsSql = `CASE WHEN proof ? 'actorScope'
 THEN jsonb_build_object('actorScope',proof->'actorScope')
 ELSE jsonb_build_object('workloadId',proof->'workloadId') END`;

export const policyActorScopeValidationSql = `
CREATE OR REPLACE FUNCTION openpc.runtime_policy_actor_scope_valid(proof jsonb)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF jsonb_typeof(proof) IS DISTINCT FROM 'object' OR openpc.current_participant_id() IS NULL
  OR openpc.current_privacy_domain_id() IS NULL THEN RETURN false; END IF;
 IF proof ? 'actorScope' THEN
  RETURN NOT (proof ? 'workloadId') AND proof->'actorScope'=jsonb_build_object('kind','PARTICIPANT',
   'participantId',openpc.current_participant_id()::text,'privacyDomainId',openpc.current_privacy_domain_id()::text);
 END IF;
 RETURN coalesce(jsonb_typeof(proof->'workloadId')='string'
  AND proof->>'workloadId' ~ '^urn:openpc:workload:[A-Za-z0-9:._-]{1,140}$',false);
END $$;
ALTER FUNCTION openpc.runtime_policy_actor_scope_valid(jsonb) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.runtime_policy_actor_scope_valid(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.runtime_policy_actor_scope_valid(jsonb) TO openpc_control_worker;
`;

-- The site authority explicitly approves the digest of the complete Explorer
-- deployment. A flag alone cannot produce this qualification. Read it from
-- the authenticated original site document, never a process-supplied binding.
CREATE OR REPLACE FUNCTION openpc.operations_explorer_cohort_source(p_environment text,p_generation uuid)
RETURNS TABLE(deployment_digest text,valid_until_ms bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT signed.site->'explorerCohort'->>'deploymentDigest',
        (signed.claims->>'12')::bigint
 FROM control.operations_generation g
 CROSS JOIN LATERAL (
   SELECT convert_from(decode(g.candidate->'source'->>'siteHex','hex'),'UTF8')::jsonb site,
          openpc.business_cbor(decode(g.candidate->'source'->>'payloadHex','hex')) claims
 ) signed
 WHERE g.environment_id=p_environment AND g.generation_id=p_generation
   AND g.state='STAGED'
   AND openpc.operations_generation_source_authenticated(p_environment,p_generation)
   AND g.requirements ? 'FEATURE:privacyExplorerIntegration'
   AND signed.site->'features'->'privacyExplorerIntegration'='true'::jsonb
   AND g.candidate->'configuration'->'features'->'privacyExplorerIntegration'='true'::jsonb
   AND signed.site->'explorerCohort'=g.candidate->'configuration'->'explorerCohort'
   AND signed.site->'explorerCohort'->>'deploymentDigest' ~ '^sha256:[0-9a-f]{64}$'
   AND (signed.claims->>'11')::bigint<=floor(extract(epoch from clock_timestamp())*1000)
   AND (signed.claims->>'12')::bigint>floor(extract(epoch from clock_timestamp())*1000);
$$;
REVOKE ALL ON FUNCTION openpc.operations_explorer_cohort_source(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.operations_explorer_cohort_source(text,uuid) TO openpc_control_owner;

CREATE OR REPLACE FUNCTION openpc.operations_generation_missing(p_environment text,p_generation uuid)
-- Native qualification reads acquire source fences and check the live clock.
-- Do not cache this readiness result under a statement-stable snapshot.
RETURNS jsonb LANGUAGE sql VOLATILE SET search_path=pg_catalog AS $$
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM control.operations_generation
 WHERE environment_id=p_environment AND generation_id=p_generation)
 THEN '["GENERATION:MISSING"]'::jsonb
 ELSE coalesce(jsonb_agg(requirement ORDER BY requirement),'[]'::jsonb) END
 FROM control.operations_generation g CROSS JOIN LATERAL jsonb_array_elements_text(g.requirements) requirement
 WHERE g.environment_id=p_environment AND g.generation_id=p_generation
 AND CASE WHEN requirement='SOURCE:C17_AUTHENTICATION'
 THEN NOT openpc.operations_generation_source_authenticated(p_environment,p_generation)
 WHEN requirement='FEATURE:privacyExplorerIntegration'
 THEN NOT EXISTS(SELECT 1 FROM openpc.operations_explorer_cohort_source(p_environment,p_generation))
 WHEN requirement='QUALIFICATION:provider.read_retry_limit'
 THEN NOT coalesce(openpc.operations_provider_retry_qualification_bound(p_environment,p_generation),false)
 ELSE NOT EXISTS(SELECT 1 FROM control.operations_generation_binding b
 WHERE b.environment_id=g.environment_id AND b.generation_id=g.generation_id AND b.requirement_id=requirement
 AND b.participant_id=g.participant_id AND b.privacy_domain_id=g.privacy_domain_id AND b.state='CURRENT'
 AND b.valid_until_ms>floor(extract(epoch from clock_timestamp())*1000)
 AND b.effective_digest=g.candidate->'configuration'->'generation'->>'contentDigest') END;
$$;

--> statement-breakpoint
CREATE OR REPLACE FUNCTION openpc.explorer_cohort_deadline(p_environment text,p_digest text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog AS $$
DECLARE approved bigint;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'
 OR p_environment!~'^[a-z][a-z0-9-]{2,31}$' OR p_digest!~'^sha256:[0-9a-f]{64}$'
 OR current_setting('transaction_isolation')<>'read committed'
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('operations-generation:'||p_environment,0))
 THEN RETURN NULL; END IF;
 WITH head AS (
  SELECT generation_id,effective_digest FROM control.operations_generation_commit
  WHERE environment_id=p_environment
    AND openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  ORDER BY sequence DESC LIMIT 1
 )
 SELECT least(source.valid_until_ms,bindings.valid_until_ms,retry.valid_until_ms,authority.valid_until_ms) INTO approved
 FROM head
 JOIN control.operations_installation i ON i.environment_id=p_environment AND i.state='ACTIVE'
   AND openpc.matches_participant(i.participant_id) AND openpc.matches_privacy(i.privacy_domain_id)
 JOIN control.operations_generation g ON g.environment_id=i.environment_id
   AND g.generation_id=head.generation_id AND g.participant_id=i.participant_id AND g.privacy_domain_id=i.privacy_domain_id
 CROSS JOIN LATERAL openpc.operations_explorer_cohort_source(p_environment,head.generation_id) source
 CROSS JOIN LATERAL (
  SELECT min(b.valid_until_ms) AS valid_until_ms
  FROM control.operations_generation_binding b
  WHERE b.environment_id=g.environment_id AND b.generation_id=g.generation_id
    AND b.participant_id=g.participant_id AND b.privacy_domain_id=g.privacy_domain_id
    AND b.state='CURRENT' AND b.effective_digest=head.effective_digest
    AND g.requirements ? b.requirement_id
    AND b.requirement_id NOT IN ('SOURCE:C17_AUTHENTICATION','FEATURE:privacyExplorerIntegration','QUALIFICATION:provider.read_retry_limit')
 ) bindings
 -- The retry receipt expires within its input validity. The current
 -- qualification state is already capped by its issuing root.
 JOIN control.operations_provider_retry_qualification retry
   ON retry.environment_id=g.environment_id AND retry.generation_id=g.generation_id
   AND retry.participant_id=g.participant_id AND retry.privacy_domain_id=g.privacy_domain_id
 CROSS JOIN LATERAL (
  SELECT state.valid_until_ms FROM control.operations_qualification_state state
  WHERE state.environment_id=retry.environment_id AND state.authority_id=retry.authority_id
    AND state.participant_id=retry.participant_id AND state.privacy_domain_id=retry.privacy_domain_id
  ORDER BY state.sequence DESC LIMIT 1
 ) authority
 WHERE g.candidate->'configuration'->'generation'->>'contentDigest'=head.effective_digest
   AND openpc.operations_generation_missing(p_environment,head.generation_id)='[]'::jsonb
   AND source.deployment_digest=p_digest;
 RETURN approved;
END $$;
ALTER FUNCTION openpc.explorer_cohort_deadline(text,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.explorer_cohort_deadline(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.explorer_cohort_deadline(text,text) TO openpc_control_reader,openpc_control_owner;

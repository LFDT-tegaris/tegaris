CREATE OR REPLACE FUNCTION openpc.operations_generation_requirements(p_schema jsonb,p_configuration jsonb)
RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT jsonb_agg(requirement ORDER BY requirement) FROM (
 SELECT 'SOURCE:C17_AUTHENTICATION' requirement
 UNION SELECT 'FEATURE:privacyExplorerIntegration'
 WHERE p_configuration->'features'->'privacyExplorerIntegration'='true'::jsonb
 UNION SELECT 'QUALIFICATION:'||key FROM jsonb_object_keys(p_configuration->'qualificationInputBindings') key
 UNION SELECT 'SECRET:'||section.key||'.'||field.key
 FROM jsonb_each(p_schema->'properties') section CROSS JOIN LATERAL jsonb_each(section.value->'properties') field
 WHERE field.value->>'$ref'='#/$defs/SecretRef'
 UNION SELECT phase||':'||component
 FROM jsonb_array_elements(p_schema->'x-openpc-settingCatalog') setting
 CROSS JOIN LATERAL jsonb_array_elements_text(setting->'componentRefs') component
 CROSS JOIN (VALUES('CONSUMER_STAGED'),('CONSUMER_EFFECTIVE')) phases(phase)
 UNION SELECT phase||':'||unit FROM (VALUES
 ('DU-PC-WORKBENCH'),('DU-PC-CONTROL'),('DU-PC-COMPILER'),('DU-PC-FLEET-CONTROL'),
 ('DU-PC-RUNTIME'),('DU-PC-FACT-BRIDGE'),('DU-ENVOY'),('DU-OTEL-COLLECTOR')) units(unit)
 CROSS JOIN (VALUES('UNIT_STAGED'),('UNIT_EFFECTIVE')) phases(phase)
 ) required;
$$;

--> statement-breakpoint

-- Narrow startup consumer read. There is no writer or bypass here. The caller
-- must prove the exact approved deployment digest in the original scope.
CREATE OR REPLACE FUNCTION openpc.explorer_cohort_deadline(p_environment text,p_digest text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog AS $$
DECLARE approved bigint;
BEGIN
 PERFORM openpc.assert_request_context(false);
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
 SELECT feature.valid_until_ms INTO approved
 FROM head
 JOIN control.operations_installation i ON i.environment_id=p_environment AND i.state='ACTIVE'
   AND openpc.matches_participant(i.participant_id) AND openpc.matches_privacy(i.privacy_domain_id)
 JOIN control.operations_generation g ON g.environment_id=i.environment_id
   AND g.generation_id=head.generation_id AND g.participant_id=i.participant_id AND g.privacy_domain_id=i.privacy_domain_id
 JOIN control.operations_generation_binding feature ON feature.environment_id=g.environment_id
   AND feature.generation_id=g.generation_id AND feature.participant_id=g.participant_id
   AND feature.privacy_domain_id=g.privacy_domain_id AND feature.requirement_id='FEATURE:privacyExplorerIntegration'
 WHERE g.state='STAGED' AND g.candidate->'configuration'->'features'->'privacyExplorerIntegration'='true'::jsonb
  AND g.requirements ? 'FEATURE:privacyExplorerIntegration'
  AND openpc.operations_generation_missing(p_environment,head.generation_id)='[]'::jsonb
  AND feature.state='CURRENT' AND feature.effective_digest=head.effective_digest AND feature.source_digest=p_digest
  AND feature.valid_until_ms>floor(extract(epoch from clock_timestamp())*1000);
 RETURN approved;
END $$;
ALTER FUNCTION openpc.explorer_cohort_deadline(text,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.explorer_cohort_deadline(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.explorer_cohort_deadline(text,text) TO openpc_control_reader,openpc_control_owner;

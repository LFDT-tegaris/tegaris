/** Closed policy data. These predicates do not resolve Identity or grant reads. */
export const ptvRecipientPolicyValidationSql = `
CREATE OR REPLACE FUNCTION openpc.ptv_recipient_policy_valid(policy jsonb,owner_id uuid)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE subject jsonb; selected jsonb; role_ref text; uuid_pattern text:='[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
BEGIN
 IF NOT coalesce(jsonb_typeof(policy)='object' AND policy ?& ARRAY['version','requiredRoles','blockedSubjects','maximumAdditionalRecipients','namedSet']
  AND policy-ARRAY['version','requiredRoles','blockedSubjects','maximumAdditionalRecipients','namedSet']='{}'::jsonb
  AND policy->'version' IN ('1'::jsonb,'2'::jsonb) AND jsonb_typeof(policy->'requiredRoles')='array'
  AND jsonb_typeof(policy->'blockedSubjects')='array' AND jsonb_typeof(policy->'maximumAdditionalRecipients')='number',false)
 THEN RETURN false; END IF;
 IF jsonb_array_length(policy->'requiredRoles') NOT BETWEEN 1 AND 64 OR jsonb_array_length(policy->'blockedSubjects')>4096
  OR (policy->>'maximumAdditionalRecipients')!~'^(0|[1-9][0-9]{0,2})$'
 THEN RETURN false; END IF;
 IF (policy->>'maximumAdditionalRecipients')::integer>256
  OR (SELECT count(DISTINCT value) FROM jsonb_array_elements(policy->'requiredRoles'))<>jsonb_array_length(policy->'requiredRoles')
  OR (SELECT count(DISTINCT value) FROM jsonb_array_elements(policy->'blockedSubjects'))<>jsonb_array_length(policy->'blockedSubjects')
 THEN RETURN false; END IF;
 FOR role_ref IN SELECT jsonb_array_elements_text(policy->'requiredRoles') LOOP
  IF role_ref IS NULL OR role_ref!~('^urn:openpc:role:'||uuid_pattern||'$') THEN RETURN false; END IF;
 END LOOP;
 FOR subject IN SELECT jsonb_array_elements(policy->'blockedSubjects') LOOP
  IF NOT coalesce(jsonb_typeof(subject)='object' AND
   ((subject->>'kind'='HUMAN' AND subject ?& ARRAY['kind','identitySubjectId'] AND subject-ARRAY['kind','identitySubjectId']='{}'::jsonb
      AND subject->>'identitySubjectId'~('^'||uuid_pattern||'$'))
   OR (subject->>'kind'='WORKLOAD' AND subject ?& ARRAY['kind','workloadId'] AND subject-ARRAY['kind','workloadId']='{}'::jsonb
      AND subject->>'workloadId'~('^urn:openpc:workload:'||uuid_pattern||'$'))),false) THEN RETURN false; END IF;
 END LOOP;
 selected:=policy->'namedSet';
 IF selected<>'null'::jsonb THEN
  IF NOT coalesce(jsonb_typeof(selected)='object' AND selected ?& ARRAY['ownerParticipantId','setId','version','digest']
   AND selected-ARRAY['ownerParticipantId','setId','version','digest']='{}'::jsonb
   AND selected->>'ownerParticipantId'=owner_id::text AND selected->>'setId'~('^'||uuid_pattern||'$')
   AND selected->>'digest'~'^sha256:[0-9a-f]{64}$' AND jsonb_typeof(selected->'version')='string'
   AND selected->>'version'~'^[1-9][0-9]{0,19}$',false) THEN RETURN false; END IF;
  IF (selected->>'version')::numeric>18446744073709551615 THEN RETURN false; END IF;
 END IF;
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION openpc.ptv_recipient_policy_valid(jsonb,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.ptv_recipient_policy_valid(jsonb,uuid) TO openpc_control_runtime,openpc_control_platform_runtime;
`;

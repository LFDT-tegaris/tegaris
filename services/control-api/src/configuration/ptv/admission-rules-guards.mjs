/** Compare approved admission rules, never serving authority. Exact current
 * provider artifacts/qualification are independently fenced by each owner. */
export const ptvAdmissionRulesSql = `
CREATE OR REPLACE FUNCTION openpc.ptv_admission_rules_match(approved jsonb,current_profile jsonb,pid uuid,privacy uuid)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF openpc.ptv_fact_profile_valid(approved,pid,privacy) IS DISTINCT FROM true
  OR openpc.ptv_fact_profile_valid(current_profile,pid,privacy) IS DISTINCT FROM true
 THEN RETURN false; END IF;
 RETURN (approved-'providers')=(current_profile-'providers')
  AND (SELECT jsonb_agg(item->'providerProfileId' ORDER BY ordinal)
    FROM jsonb_array_elements(approved->'providers') WITH ORDINALITY entries(item,ordinal))
   = (SELECT jsonb_agg(item->'providerProfileId' ORDER BY ordinal)
    FROM jsonb_array_elements(current_profile->'providers') WITH ORDINALITY entries(item,ordinal));
END $$;
ALTER FUNCTION openpc.ptv_admission_rules_match(jsonb,jsonb,uuid,uuid) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.ptv_admission_rules_match(jsonb,jsonb,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.ptv_admission_rules_match(jsonb,jsonb,uuid,uuid)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;
`;

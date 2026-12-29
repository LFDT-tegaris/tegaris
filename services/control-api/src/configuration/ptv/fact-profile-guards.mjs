import { ptvAdmissionRulesSql } from './admission-rules-guards.mjs';
import { configurationErrorCodes } from '../persistence/types.ts';

const keys = [
  'version',
  'profileId',
  'participantId',
  'privacyDomainId',
  'runtimeTargetId',
  'factProducerWorkloadId',
  'chainId',
  'networkId',
  'genesisDigest',
  'providers',
  'finality',
  'maximumStalenessMs',
];
const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const failure = configurationErrorCodes.invalidContract;

/** Data/immutability guards only. Authentication, permission, qualification and
 * live source custody remain independent mandatory checks at Fact admission. */
export const ptvFactProfileGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.ptv_fact_profile_valid(profile jsonb,pid uuid,privacy uuid)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE provider jsonb; finality jsonb; previous_id text; seen_digests text[]:=ARRAY[]::text[];
BEGIN
 IF NOT coalesce(jsonb_typeof(profile)='object'
  AND profile ?& ARRAY[${keys.map((k) => `'${k}'`).join(',')}]
  AND profile-ARRAY[${keys.map((k) => `'${k}'`).join(',')}]='{}'::jsonb
  AND profile->'version' IN ('1'::jsonb,'2'::jsonb) AND jsonb_typeof(profile->'maximumStalenessMs')='number'
  AND jsonb_typeof(profile->'providers')='array' AND jsonb_typeof(profile->'finality')='object',false)
 THEN RETURN false; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(profile) entry WHERE entry.key NOT IN ('version','providers','finality','maximumStalenessMs')
   AND jsonb_typeof(entry.value)<>'string')
  OR profile->>'profileId'!~'^${uuid}$' OR profile->>'participantId'<>pid::text
  OR profile->>'privacyDomainId'<>privacy::text OR profile->>'runtimeTargetId'!~'^${uuid}$'
  OR profile->>'factProducerWorkloadId'!~'^urn:openpc:workload:${uuid}$'
  OR profile->>'genesisDigest'!~'^[0-9a-f]{64}$'
  OR profile->>'chainId'!~'^[1-9][0-9]{0,19}$'
  OR profile->>'maximumStalenessMs'!~'^[1-9][0-9]{0,15}$'
  OR length(profile->>'networkId') NOT BETWEEN 1 AND 256
  OR profile->>'networkId'~'[[:cntrl:]]'
 THEN RETURN false; END IF;
 IF (profile->>'chainId')::numeric>18446744073709551615
  OR (profile->>'maximumStalenessMs')::numeric>9007199254740991
  OR jsonb_array_length(profile->'providers') NOT BETWEEN 1 AND 16
 THEN RETURN false; END IF;
 FOR provider IN SELECT value FROM jsonb_array_elements(profile->'providers') LOOP
  IF NOT coalesce(jsonb_typeof(provider)='object' AND provider ?& ARRAY['providerProfileId','providerProfileDigest']
   AND provider-ARRAY['providerProfileId','providerProfileDigest']='{}'::jsonb
   AND jsonb_typeof(provider->'providerProfileId')='string' AND jsonb_typeof(provider->'providerProfileDigest')='string'
   AND provider->>'providerProfileId'~'^${uuid}$' AND provider->>'providerProfileDigest'~'^[0-9a-f]{64}$',false)
  THEN RETURN false; END IF;
  IF (previous_id IS NOT NULL AND previous_id>=provider->>'providerProfileId')
   OR provider->>'providerProfileDigest'=ANY(seen_digests) THEN RETURN false; END IF;
  previous_id:=provider->>'providerProfileId';
  seen_digests:=array_append(seen_digests,provider->>'providerProfileDigest');
 END LOOP;
 finality:=profile->'finality';
 IF NOT coalesce(finality ?& ARRAY['ruleId','confirmations','requiredObservations']
  AND finality-ARRAY['ruleId','confirmations','requiredObservations']='{}'::jsonb
  AND jsonb_typeof(finality->'ruleId')='string'
  AND jsonb_typeof(finality->'confirmations')='number' AND jsonb_typeof(finality->'requiredObservations')='number'
  AND finality->>'ruleId'~'^urn:openpc:finality-rule:${uuid}$'
  AND finality->>'confirmations'~'^[1-9][0-9]{0,9}$' AND finality->>'requiredObservations'~'^[1-9][0-9]?$'
 ,false) THEN RETURN false; END IF;
 RETURN (finality->>'confirmations')::numeric<=2147483647
  AND (finality->>'requiredObservations')::integer<=jsonb_array_length(profile->'providers');
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION openpc.ptv_fact_profile_valid(jsonb,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.ptv_fact_profile_valid(jsonb,uuid,uuid)
 TO openpc_control_runtime,openpc_control_platform_runtime,openpc_control_owner,openpc_control_reader;

CREATE OR REPLACE FUNCTION openpc.guard_ptv_fact_profile()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP='UPDATE' AND NEW.ptv_fact_admission_profile IS DISTINCT FROM OLD.ptv_fact_admission_profile
 THEN RAISE EXCEPTION '${failure}-IMMUTABLE-PTV-PROFILE'; END IF;
 IF NEW.ptv_recipient_policy IS NULL AND NEW.ptv_fact_admission_profile IS NULL THEN RETURN NEW; END IF;
 IF NEW.ptv_recipient_policy IS NULL OR NEW.effect<>'WRITE'
  OR openpc.ptv_fact_profile_valid(NEW.ptv_fact_admission_profile,NEW.participant_id,NEW.privacy_domain_id) IS DISTINCT FROM true
 THEN RAISE EXCEPTION '${failure}-PTV-PROFILE'; END IF;
 PERFORM 1 FROM control.contract_runtime_binding binding WHERE binding.participant_id=NEW.participant_id
  AND binding.privacy_domain_id=NEW.privacy_domain_id AND binding.runtime_binding_id=NEW.runtime_binding_id
  AND binding.chain_id=NEW.ptv_fact_admission_profile->>'chainId'
  AND binding.network_id=NEW.ptv_fact_admission_profile->>'networkId'
  AND binding.genesis_digest='sha256:'||(NEW.ptv_fact_admission_profile->>'genesisDigest') FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION '${failure}-PTV-PROFILE-BINDING'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION openpc.guard_ptv_fact_profile() FROM PUBLIC;
DROP TRIGGER IF EXISTS ptv_fact_profile_guard ON control.contract_method_policy;
CREATE TRIGGER ptv_fact_profile_guard BEFORE INSERT OR UPDATE ON control.contract_method_policy
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_ptv_fact_profile();

-- Narrow owner-rights metadata predicate; no source payload or mutation is released.
DROP POLICY IF EXISTS ptv_profile_metadata_read ON control.contract_method_policy;
CREATE POLICY ptv_profile_metadata_read ON control.contract_method_policy FOR SELECT TO openpc_control_owner
 USING(openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id));
DROP POLICY IF EXISTS ptv_target_metadata_read ON control.runtime_target;
CREATE POLICY ptv_target_metadata_read ON control.runtime_target FOR SELECT TO openpc_control_owner
 USING(openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id));
${ptvAdmissionRulesSql}
CREATE OR REPLACE FUNCTION openpc.ptv_profile_binding_current(pid uuid,privacy uuid,binding jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
 SELECT openpc.matches_participant(pid) AND openpc.matches_privacy(privacy)
  AND EXISTS(SELECT 1 FROM control.contract_method_policy m JOIN control.runtime_target t
    ON t.participant_id=m.participant_id AND t.privacy_domain_id=m.privacy_domain_id
     AND t.runtime_target_id::text=binding->'profile'->>'runtimeTargetId'
   WHERE m.participant_id=pid AND m.privacy_domain_id=privacy AND m.effect='WRITE' AND m.state='ACTIVE'
    AND m.ptv_recipient_policy IS NOT NULL AND binding->>'kind'='PtvFactAdmissionProfile'
    AND openpc.ptv_admission_rules_match(m.ptv_fact_admission_profile,binding->'profile',pid,privacy)
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(binding->'profile'->'providers') selected
     WHERE NOT EXISTS(SELECT 1 FROM control.provider_profile provider
      WHERE provider.participant_id=pid AND provider.privacy_domain_id=privacy
       AND provider.provider_profile_id::text=selected->>'providerProfileId'
       AND provider.behavior_fingerprint='sha256:'||(selected->>'providerProfileDigest')
       AND provider.state<>'RETIRED'))
    AND m.ptv_fact_admission_profile->>'profileId'=binding->>'id'
    AND t.state NOT IN ('QUARANTINED','INCOMPATIBLE'))
$$;
ALTER FUNCTION openpc.ptv_profile_binding_current(uuid,uuid,jsonb) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.ptv_profile_binding_current(uuid,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.ptv_profile_binding_current(uuid,uuid,jsonb)
 TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;

CREATE OR REPLACE FUNCTION openpc.lock_ptv_method_profile(method uuid)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE profile jsonb;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1'
 THEN RAISE EXCEPTION '${failure}-PTV-PROFILE-CONTEXT'; END IF;
 SELECT m.ptv_fact_admission_profile INTO STRICT profile FROM control.contract_method_policy m
 WHERE m.participant_id=openpc.current_participant_id() AND m.privacy_domain_id=openpc.current_privacy_domain_id()
  AND m.contract_method_policy_id=method AND m.state='ACTIVE' AND m.effect='WRITE' FOR SHARE;
 IF openpc.ptv_fact_profile_valid(profile,openpc.current_participant_id(),openpc.current_privacy_domain_id()) IS DISTINCT FROM true
 THEN RAISE EXCEPTION '${failure}-PTV-PROFILE'; END IF;
 RETURN profile;
END $$;
ALTER FUNCTION openpc.lock_ptv_method_profile(uuid) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.lock_ptv_method_profile(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.lock_ptv_method_profile(uuid) TO openpc_control_reader;

-- Read-only metadata and locks. This grants no payload materialization capability.
CREATE OR REPLACE FUNCTION openpc.lock_ptv_profile_source(profile uuid,target uuid)
RETURNS TABLE(input_id uuid,configuration_digest bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE method record;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1' OR profile IS NULL OR target IS NULL
 THEN RAISE EXCEPTION '${failure}-PTV-PROFILE-CONTEXT'; END IF;
 PERFORM openpc.lock_fact_workload_context();
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('module-admission:'||openpc.current_participant_id()::text||':'||openpc.current_privacy_domain_id()::text,0));
 FOR method IN SELECT m.* FROM control.contract_method_policy m
  WHERE m.participant_id=openpc.current_participant_id() AND m.privacy_domain_id=openpc.current_privacy_domain_id()
   AND m.state='ACTIVE' AND m.effect='WRITE' AND m.ptv_recipient_policy IS NOT NULL
   AND m.ptv_fact_admission_profile->>'profileId'=profile::text
   AND m.ptv_fact_admission_profile->>'runtimeTargetId'=target::text ORDER BY m.contract_method_policy_id FOR SHARE LOOP
  IF openpc.ptv_fact_profile_valid(method.ptv_fact_admission_profile,method.participant_id,method.privacy_domain_id) IS DISTINCT FROM true
  THEN RAISE EXCEPTION '${failure}-PTV-PROFILE'; END IF;
 END LOOP;
 IF NOT FOUND THEN RAISE EXCEPTION '${failure}-PTV-PROFILE-MISSING'; END IF;
 RETURN QUERY SELECT i.runtime_configuration_input_id,i.configuration_digest
 FROM control.runtime_configuration_input i JOIN control.runtime_configuration_input_current_metadata current_input
  ON current_input.runtime_configuration_input_id=i.runtime_configuration_input_id
 WHERE i.participant_id=openpc.current_participant_id() AND i.privacy_domain_id=openpc.current_privacy_domain_id()
  AND i.selected AND EXISTS(SELECT 1 FROM jsonb_array_elements(i.resource_bindings) binding
    WHERE binding->>'kind'='PtvFactAdmissionProfile' AND binding->>'id'=profile::text
     AND binding->'profile'->>'runtimeTargetId'=target::text)
 FOR SHARE OF i;
END $$;
ALTER FUNCTION openpc.lock_ptv_profile_source(uuid,uuid) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.lock_ptv_profile_source(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.lock_ptv_profile_source(uuid,uuid) TO openpc_control_reader;

CREATE OR REPLACE FUNCTION openpc.lock_ptv_qualified_provider(provider uuid,digest text)
RETURNS TABLE(valid_until_ns bigint,endpoint_secret_ref text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE expiry bigint;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1'
 THEN RAISE EXCEPTION '${failure}-PTV-PROVIDER-CONTEXT'; END IF;
 -- Reuse the real provider qualification/observation owner, not an indexer admission.
 expiry:=openpc.lock_indexer_qualified_provider(provider,digest);
 IF expiry IS NULL THEN RAISE EXCEPTION '${failure}-PTV-PROVIDER'; END IF;
 RETURN QUERY SELECT expiry,p.endpoint_secret_ref FROM control.provider_profile p
 WHERE p.participant_id=openpc.current_participant_id() AND p.privacy_domain_id=openpc.current_privacy_domain_id()
  AND p.provider_profile_id=provider AND p.behavior_fingerprint=digest FOR SHARE;
END $$;
ALTER FUNCTION openpc.lock_ptv_qualified_provider(uuid,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.lock_ptv_qualified_provider(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.lock_ptv_qualified_provider(uuid,text) TO openpc_control_reader;
`;

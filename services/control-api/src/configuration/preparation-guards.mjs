import { policyGenerationFenceSql } from '../../../module-registry/src/db/policy-generation-fence.mjs';

/** Preparation provenance is absence, never a fabricated policy or serving grant. */
export const preparationGuardsSql = `
${policyGenerationFenceSql}
CREATE OR REPLACE FUNCTION openpc.configuration_policy_provenance(pid uuid, privacy uuid)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE selected text; cardinality bigint;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF pid IS DISTINCT FROM openpc.current_participant_id() OR privacy IS DISTINCT FROM openpc.current_privacy_domain_id()
 THEN RAISE EXCEPTION 'DATA-6001-CONTEXT-INVALID'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('openpc-policy-generations:'||pid::text||':'||privacy::text,0));
 SELECT count(*),min('sha256:'||encode(generation_digest,'hex')) INTO cardinality,selected
 FROM control.policy_generation WHERE participant_id=pid AND privacy_domain_id=privacy AND active AND state='ACTIVE';
 IF cardinality=1 THEN RETURN selected; END IF;
 -- Multiple policy sets may be active. Only an unambiguous serving
 -- generation can establish provenance across this entire privacy domain.
 IF cardinality>1 THEN
  SELECT CASE WHEN bool_and(coalesce(t.state='ACTIVE_MATCHED'
    AND t.active_generation_digest=t.desired_generation_digest
    AND t.policy_generation_digest IS NOT NULL,false))
    AND count(DISTINCT t.policy_generation_digest)=1 THEN min(t.policy_generation_digest) END
  INTO selected FROM control.runtime_target t
  WHERE t.participant_id=pid AND t.privacy_domain_id=privacy;
  IF selected IS NOT NULL AND EXISTS (
   SELECT 1 FROM control.policy_generation g WHERE g.participant_id=pid AND g.privacy_domain_id=privacy
    AND g.active AND g.state='ACTIVE' AND 'sha256:'||encode(g.generation_digest,'hex')=selected
  ) THEN RETURN selected; END IF;
 END IF;
 IF cardinality<>0 THEN RAISE EXCEPTION 'DATA-6007-CONFIGURATION-POLICY-UNAVAILABLE'; END IF;
 -- A published generation can require fresh provider preparation before its
 -- first activation. Bind that preparation to the sole approved generation,
 -- never to an arbitrary or failed generation.
 SELECT count(*),min('sha256:'||encode(g.generation_digest,'hex')) INTO cardinality,selected
 FROM control.policy_generation g
 JOIN control.policy_release_bundle r ON r.participant_id=g.participant_id
  AND r.privacy_domain_id=g.privacy_domain_id
  AND r.policy_version_id=g.policy_version_id
  AND r.approval_request_id=g.approval_request_id
  AND r.manifest_digest=g.generation_digest
  AND r.state IN ('PUBLISHED','STAGED')
 WHERE g.participant_id=pid AND g.privacy_domain_id=privacy
  AND g.state='PREPARED' AND NOT g.active;
 IF cardinality=1 THEN RETURN selected; END IF;
 IF cardinality<>0 OR EXISTS(SELECT 1 FROM control.policy_generation WHERE participant_id=pid AND privacy_domain_id=privacy)
 THEN RAISE EXCEPTION 'DATA-6007-CONFIGURATION-POLICY-UNAVAILABLE'; END IF;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION openpc.configuration_policy_provenance(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.configuration_policy_provenance(uuid,uuid) TO openpc_control_runtime,openpc_control_worker;

CREATE OR REPLACE FUNCTION openpc.guard_configuration_preparation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF NEW.participant_id IS DISTINCT FROM openpc.current_participant_id() OR NEW.privacy_domain_id IS DISTINCT FROM openpc.current_privacy_domain_id()
 THEN RAISE EXCEPTION 'DATA-6001-CONTEXT-INVALID'; END IF;
 IF TG_OP='UPDATE' AND (NEW.participant_id IS DISTINCT FROM OLD.participant_id OR NEW.privacy_domain_id IS DISTINCT FROM OLD.privacy_domain_id)
 THEN RAISE EXCEPTION 'DATA-6007-PREPARATION-SCOPE-IMMUTABLE'; END IF;
 IF NEW.policy_generation_digest IS NULL THEN
  IF TG_TABLE_NAME='configuration_work' THEN
   IF NEW.work_kind NOT IN ('PROVIDER_QUALIFICATION','INDEXER_ADMISSION','PROJECTION_VALIDATION')
   THEN RAISE EXCEPTION 'DATA-6007-SERVING-POLICY-REQUIRED'; END IF;
  END IF;
  IF TG_TABLE_NAME='provider_profile' AND
    ((TG_OP='INSERT' AND openpc.current_action_intent_id()='ACT-PROVIDER_PROFILES_CREATE_RESOURCE-V1') OR
     (TG_OP='UPDATE' AND openpc.current_action_intent_id() IN ('ACT-PROVIDER_PROFILES_UPDATE_RESOURCE-V1','ACT-PROVIDER_APPROVE_QUALIFICATION-V1'))) THEN
   RETURN NEW;
  END IF;
  IF TG_TABLE_NAME='configuration_work' THEN
   IF NEW.work_kind='PROVIDER_QUALIFICATION'
     AND TG_OP='INSERT' AND openpc.current_action_intent_id()='ACT-PROVIDER_APPROVE_QUALIFICATION-V1'
     AND NEW.operation_id=openpc.current_operation_id() THEN
    RETURN NEW;
   END IF;
  END IF;
  IF TG_OP='INSERT' OR OLD.policy_generation_digest IS NOT NULL THEN
   IF openpc.configuration_policy_provenance(NEW.participant_id,NEW.privacy_domain_id) IS NOT NULL
   THEN RAISE EXCEPTION 'DATA-6007-PREPARATION-PROVENANCE-REQUIRED'; END IF;
  END IF;
 END IF;
 RETURN NEW;
END $$;

-- Work is inserted before the candidate and idempotency result are consumed.
-- Check their final committed lineage at the end of the same transaction.
CREATE OR REPLACE FUNCTION openpc.guard_neutral_provider_qualification()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.work_kind='PROVIDER_QUALIFICATION' AND NEW.policy_generation_digest IS NULL THEN
  IF NOT EXISTS (
   SELECT 1 FROM control.mutation_candidate c JOIN control.idempotency_record r
    ON r.participant_id=c.participant_id AND r.privacy_domain_id=c.privacy_domain_id
     AND r.operation_id=c.consumed_operation_id AND r.input_digest=c.candidate_digest
     AND r.catalog_operation_id=c.catalog_operation_id AND r.action_intent_id=c.action_intent_id
     AND r.principal_id=c.maker_principal_id AND r.idempotency_key=c.idempotency_key
     AND r.expected_aggregate_version=c.expected_revision
   WHERE c.participant_id=NEW.participant_id AND c.privacy_domain_id=NEW.privacy_domain_id
    AND c.resource_id=NEW.resource_id AND c.consumed_operation_id=NEW.operation_id
    AND c.catalog_operation_id='CFG-OP-QUALIFY-PROVIDER-PROFILE'
    AND c.action_intent_id='ACT-PROVIDER_APPROVE_QUALIFICATION-V1'
    AND c.state='CONSUMED' AND r.terminal_state='COMMITTED'
    AND c.candidate_document->>'inputDigest'=NEW.input_digest
    AND c.candidate_digest=sha256(convert_to(openpc.signing_canonical_json(c.candidate_document),'UTF8'))
  ) THEN RAISE EXCEPTION 'DATA-6007-PROVIDER-QUALIFICATION-CUSTODY'; END IF;
 END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS neutral_provider_qualification ON control.configuration_work;
CREATE CONSTRAINT TRIGGER neutral_provider_qualification AFTER INSERT ON control.configuration_work
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.guard_neutral_provider_qualification();

CREATE OR REPLACE FUNCTION openpc.guard_neutral_provider_profile()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE action text;
BEGIN
 IF NEW.policy_generation_digest IS NOT NULL THEN RETURN NULL; END IF;
 IF TG_OP='UPDATE' AND OLD.policy_generation_digest IS NULL THEN RETURN NULL; END IF;
 action:=openpc.current_action_intent_id();
 IF NOT EXISTS (
  SELECT 1 FROM control.mutation_candidate c JOIN control.idempotency_record r
   ON r.participant_id=c.participant_id AND r.privacy_domain_id=c.privacy_domain_id
    AND r.operation_id=c.consumed_operation_id AND r.input_digest=c.candidate_digest
    AND r.catalog_operation_id=c.catalog_operation_id AND r.action_intent_id=c.action_intent_id
    AND r.principal_id=c.maker_principal_id AND r.idempotency_key=c.idempotency_key
    AND r.expected_aggregate_version=c.expected_revision
  WHERE c.participant_id=NEW.participant_id AND c.privacy_domain_id=NEW.privacy_domain_id
   AND c.resource_id=NEW.provider_profile_id AND c.consumed_operation_id=openpc.current_operation_id()
   AND c.action_intent_id=action AND c.state='CONSUMED' AND r.terminal_state='COMMITTED'
   AND c.candidate_digest=sha256(convert_to(openpc.signing_canonical_json(c.candidate_document),'UTF8'))
   AND c.expected_revision=CASE WHEN TG_OP='INSERT' THEN 0 ELSE OLD.revision END
   AND NEW.revision=c.expected_revision+1
   AND ((TG_OP='INSERT' AND c.catalog_operation_id='CFG-OP-CREATE-PROVIDER-PROFILE'
       AND c.candidate_document->>'behaviorFingerprint'=NEW.behavior_fingerprint
       AND c.candidate_document->>'chainId'=NEW.chain_id
       AND c.candidate_document->>'endpointSecretRef'=NEW.endpoint_secret_ref)
    OR (TG_OP='UPDATE' AND c.catalog_operation_id='CFG-OP-UPDATE-PROVIDER-PROFILE'
       AND c.candidate_document->>'replacementDigest'=NEW.behavior_fingerprint)
    OR (TG_OP='UPDATE' AND c.catalog_operation_id='CFG-OP-QUALIFY-PROVIDER-PROFILE'
       AND c.candidate_document->>'inputDigest'=NEW.behavior_fingerprint))
 ) THEN RAISE EXCEPTION 'DATA-6007-PROVIDER-PROFILE-CUSTODY'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS neutral_provider_profile ON control.provider_profile;
CREATE CONSTRAINT TRIGGER neutral_provider_profile AFTER INSERT OR UPDATE ON control.provider_profile
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.guard_neutral_provider_profile();
${['provider_profile', 'indexer_profile', 'projection_plan', 'runtime_target', 'configuration_work']
  .map(
    (table) => `
DROP TRIGGER IF EXISTS configuration_preparation_fence ON control.${table};
CREATE TRIGGER configuration_preparation_fence BEFORE INSERT OR UPDATE OR DELETE ON control.${table}
 FOR EACH STATEMENT EXECUTE FUNCTION openpc.guard_policy_generation_fence();
DROP TRIGGER IF EXISTS configuration_preparation_provenance ON control.${table};
CREATE TRIGGER configuration_preparation_provenance BEFORE INSERT OR UPDATE ON control.${table}
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_configuration_preparation();`,
  )
  .join('\n')}

-- Reference fences only: these owners retain their own row provenance and
-- immutable-publication checks, not configuration preparation semantics.
${[
  ['runtime_configuration_generation', 'TRY_CIGL_INSERT'],
  ['cigl_settings', 'TRY'],
]
  .map(
    ([table, mode]) => `
DROP TRIGGER IF EXISTS ${table}_reference_fence ON control.${table};
CREATE TRIGGER ${table}_reference_fence BEFORE INSERT OR UPDATE OR DELETE ON control.${table}
 FOR EACH STATEMENT EXECUTE FUNCTION openpc.guard_policy_generation_fence('${mode}');`,
  )
  .join('\n')}
`;

// Closed metadata CREATE owners. Method/argument admission keeps its existing semantics.
const metadataRegistrationActions = {
  abi_artifact: 'ACT-ABI_ARTIFACTS_CREATE_RESOURCE-V1',
  logical_contract_asset: 'ACT-LOGICAL_CONTRACT_ASSETS_CREATE_RESOURCE-V1',
  contract_runtime_binding: 'ACT-CONTRACT_RUNTIME_BINDINGS_CREATE_RESOURCE-V1',
};

/** Contract registration provenance is immutable history, never a serving lease. */
export const contractRegistrationGuardsSql = `
GRANT EXECUTE ON FUNCTION openpc.configuration_policy_provenance(uuid,uuid) TO openpc_control_platform_runtime;
${[
  'abi_artifact',
  'logical_contract_asset',
  'contract_runtime_binding',
  'typed_argument_rule_version',
  'contract_method_policy',
]
  .map(
    (table) => `
CREATE OR REPLACE FUNCTION openpc.guard_${table}_registration()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE expected text;
BEGIN
 IF TG_TABLE_SCHEMA<>'control' OR TG_TABLE_NAME<>'${table}' OR TG_OP NOT IN ('INSERT','UPDATE')
 THEN RAISE EXCEPTION 'DATA-6004-CONTRACT-REGISTRATION-OWNER'; END IF;
 PERFORM openpc.assert_request_context(true);
 IF NEW.participant_id IS DISTINCT FROM openpc.current_participant_id() OR NEW.privacy_domain_id IS DISTINCT FROM openpc.current_privacy_domain_id()
 THEN RAISE EXCEPTION 'DATA-6001-CONTEXT-INVALID'; END IF;
 ${
   table === 'contract_runtime_binding'
     ? `IF TG_OP='INSERT' AND NEW.catalogue_version_id IS NOT NULL THEN
  IF current_setting('openpc.action_intent_id',true) IS DISTINCT FROM 'ACT-CONTRACT_RUNTIME_BINDINGS_CREATE_RESOURCE-V1'
    OR current_setting('openpc.platform_catalogue_projection_operation',true) IS DISTINCT FROM 'CFG-OP-PLATFORM-CREATE-ALLOCATION'
    OR NOT EXISTS(SELECT 1 FROM control.platform_contract_version version
      WHERE version.platform_contract_version_id=NEW.catalogue_version_id
        AND version.platform_context_id::text=current_setting('openpc.platform_catalogue_context_id',true)
        AND version.state='ACTIVE')
  THEN RAISE EXCEPTION 'DATA-6004-CONTRACT-REGISTRATION-OWNER'; END IF;
 END IF;`
     : ''
 }
 ${
   table === 'contract_method_policy'
     ? `-- The statement fence serializes registrations in this Participant and domain.
 IF EXISTS (SELECT 1 FROM control.contract_method_policy existing
   WHERE existing.participant_id=NEW.participant_id AND existing.privacy_domain_id=NEW.privacy_domain_id
     AND existing.runtime_binding_id=NEW.runtime_binding_id AND existing.selector=NEW.selector
     AND existing.contract_method_policy_id<>NEW.contract_method_policy_id
     AND existing.canonical_signature<>NEW.canonical_signature
     AND existing.state IN ('PREPARED','ACTIVE'))
 THEN RAISE EXCEPTION 'DATA-6007-CONTRACT-SELECTOR-COLLISION'; END IF;`
     : ''
 }
 IF TG_OP='UPDATE' THEN
  IF NEW.participant_id IS DISTINCT FROM OLD.participant_id OR NEW.privacy_domain_id IS DISTINCT FROM OLD.privacy_domain_id
    OR NEW.policy_generation_digest IS DISTINCT FROM OLD.policy_generation_digest
    ${table === 'contract_runtime_binding' ? 'OR NEW.catalogue_version_id IS DISTINCT FROM OLD.catalogue_version_id' : ''}
  THEN RAISE EXCEPTION 'DATA-6007-CONTRACT-REGISTRATION-IMMUTABLE'; END IF;
 ELSE
  ${
    metadataRegistrationActions[table]
      ? `IF current_setting('openpc.action_intent_id')='${metadataRegistrationActions[table]}' THEN
   -- Atomic administrative approval/evidence owns this inert catalogue entry.
   expected:=NULL;
  ${
    ['abi_artifact', 'logical_contract_asset'].includes(table)
      ? `ELSIF current_setting('openpc.action_intent_id')='ACT-CONTRACT_RUNTIME_BINDINGS_CREATE_RESOURCE-V1'
    AND current_setting('openpc.platform_catalogue_projection_operation',true)='CFG-OP-PLATFORM-CREATE-ALLOCATION'
    AND nullif(current_setting('openpc.platform_catalogue_context_id',true),'') IS NOT NULL THEN
   -- The fenced, independently approved allocation owns its inert recipient
   -- projection. Ordinary binding creation has no catalogue projection scope.
   expected:=NULL;
  `
      : ''
  }ELSIF current_setting('openpc.action_intent_id')='ACT-PARTICIPANTS_UPDATE_RESOURCE-V1' THEN
   -- Preserve the separate transfer owner and its deferred custody guard.
   expected:=openpc.configuration_policy_provenance(NEW.participant_id,NEW.privacy_domain_id);
  ELSE RAISE EXCEPTION 'DATA-6004-CONTRACT-REGISTRATION-OWNER'; END IF;`
      : 'expected:=openpc.configuration_policy_provenance(NEW.participant_id,NEW.privacy_domain_id);'
  }
  IF NEW.policy_generation_digest IS DISTINCT FROM expected
  THEN RAISE EXCEPTION 'DATA-6007-CONTRACT-REGISTRATION-PROVENANCE'; END IF;
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS contract_registration_fence ON control.${table};
CREATE TRIGGER contract_registration_fence BEFORE INSERT OR UPDATE OR DELETE ON control.${table}
 FOR EACH STATEMENT EXECUTE FUNCTION openpc.guard_policy_generation_fence();
DROP TRIGGER IF EXISTS contract_registration_provenance ON control.${table};
CREATE TRIGGER contract_registration_provenance BEFORE INSERT OR UPDATE ON control.${table}
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_${table}_registration();
`,
  )
  .join('\n')}
`;

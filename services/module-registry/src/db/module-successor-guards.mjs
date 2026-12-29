import { moduleInventoryLimit } from '../domain/module-release-limits.js';
import { moduleSuccessorProvenanceSql } from './module-successor-provenance-guards.mjs';

/** A single governed anchor receipt binds every actual changed row. The numeric
 * member encoding is deliberately independent of the native string-map CBOR. */
export const moduleSuccessorGuardSql = `
${moduleSuccessorProvenanceSql}
CREATE OR REPLACE FUNCTION openpc.check_module_successor_state(receipt control.audit_occurrence)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE transition control.module_successor_transition%ROWTYPE; evaluation control.module_lifecycle_evaluation%ROWTYPE;
 candidate control.mutation_candidate%ROWTYPE; installation control.module_installation%ROWTYPE;
 old_version control.module_version%ROWTYPE; new_version control.module_version%ROWTYPE;
 old_config control.module_configuration_generation%ROWTYPE; new_config control.module_configuration_generation%ROWTYPE;
 prior_transition control.module_successor_transition%ROWTYPE;
 members jsonb; member jsonb; descriptor jsonb; before_projection jsonb; after_projection jsonb;
 anchor_before jsonb; anchor_after jsonb; metadata jsonb; previous_metadata jsonb;
 installation_id uuid; prior_operation uuid; prior_module text:=''; member_count integer:=0; anchor_count integer:=0;
BEGIN
 IF receipt.catalog_operation_id<>'MOD-OP-UPGRADE' OR receipt.aggregate_type<>'module-registration'
  OR receipt.before_existence<>1 OR receipt.after_existence<>1 OR receipt.before_revision<1
  OR receipt.after_revision<>receipt.before_revision+1
 THEN RAISE EXCEPTION 'DATA-6021-MODULE-SUCCESSOR-TRANSITION'; END IF;
 SELECT * INTO STRICT transition FROM control.module_successor_transition t
  WHERE t.participant_id=receipt.participant_id AND t.privacy_domain_id=receipt.privacy_domain_id
   AND t.operation_id=receipt.operation_id;
 SELECT * INTO STRICT evaluation FROM control.module_lifecycle_evaluation e
  WHERE e.participant_id=receipt.participant_id AND e.privacy_domain_id=receipt.privacy_domain_id
   AND e.operation_id=receipt.operation_id AND e.module_installation_id=receipt.aggregate_id
   AND e.revision=receipt.after_revision AND e.result_digest=sha256(e.result_cbor);
 SELECT * INTO STRICT candidate FROM control.mutation_candidate c WHERE c.participant_id=receipt.participant_id
  AND c.privacy_domain_id=receipt.privacy_domain_id AND c.consumed_operation_id=receipt.operation_id
  AND c.catalog_operation_id=receipt.catalog_operation_id AND c.state='CONSUMED'
  AND c.resource_id=receipt.aggregate_id AND c.expected_revision=receipt.before_revision;
 members:=openpc.business_cbor(transition.members_cbor);
 IF jsonb_typeof(members) IS DISTINCT FROM 'array' OR jsonb_array_length(members) NOT BETWEEN 1 AND ${moduleInventoryLimit}
  OR jsonb_typeof(candidate.candidate_document->'members') IS DISTINCT FROM 'array'
  OR jsonb_array_length(candidate.candidate_document->'members')<>jsonb_array_length(members)
  OR candidate.candidate_document-ARRAY['actionIntentId','actionIntentDigest','expectedRevision','targetRef','sourceDigest','successorDigest','members','evidence','reason']<>'{}'::jsonb
  OR candidate.candidate_document->>'targetRef' IS DISTINCT FROM 'urn:openpc:resource:'||receipt.aggregate_id::text
  OR candidate.candidate_document->>'expectedRevision' IS DISTINCT FROM receipt.before_revision::text
  OR candidate.candidate_document->>'actionIntentId' IS DISTINCT FROM receipt.action_intent_id
  OR candidate.candidate_document->>'sourceDigest' IS DISTINCT FROM 'sha256:'||encode(transition.source_digest,'hex')
  OR candidate.candidate_document->>'successorDigest' IS DISTINCT FROM 'sha256:'||encode(transition.successor_digest,'hex')
  OR candidate.candidate_document->'evidence' IS DISTINCT FROM jsonb_build_object(
   'migrationStrategy','EXPAND_MIGRATE_CONTRACT','preservationDigest','sha256:'||encode(transition.preservation_digest,'hex'),
   'comparisonDigest','sha256:'||encode(transition.comparison_digest,'hex'))
 THEN RAISE EXCEPTION 'DATA-6021-MODULE-SUCCESSOR-CANDIDATE'; END IF;
 metadata:=jsonb_build_object('11',openpc.business_bytes(transition.members_digest),
  '12',openpc.business_bytes(transition.preservation_digest),'13',openpc.business_bytes(transition.comparison_digest),
  '14',openpc.business_bytes(transition.source_digest),'15',openpc.business_bytes(transition.successor_digest));
 FOR member IN SELECT value FROM jsonb_array_elements(members) LOOP
  IF jsonb_typeof(member) IS DISTINCT FROM 'object' OR NOT member ?& ARRAY['0','1','2','3','4','5','6','7','8','9','10','11','12']
   OR member-ARRAY['0','1','2','3','4','5','6','7','8','9','10','11','12']<>'{}'::jsonb
   OR (member->>'0') COLLATE "C"<=prior_module COLLATE "C" OR member->>'4'!~'^[1-9][0-9]*$' OR member->>'8'!~'^[1-9][0-9]*$'
   OR (member->>'5')::numeric<>(member->>'4')::numeric+1 OR (member->>'9')::numeric<>(member->>'8')::numeric+1
  THEN RAISE EXCEPTION 'DATA-6021-MODULE-SUCCESSOR-MEMBER'; END IF;
  prior_module:=member->>'0';
  installation_id:=encode(decode(member->'1'->>'bytes','hex'),'hex')::uuid;
  prior_operation:=encode(decode(member->'12'->>'bytes','hex'),'hex')::uuid;
  SELECT * INTO STRICT installation FROM control.module_installation m WHERE m.participant_id=receipt.participant_id
   AND m.privacy_domain_id=receipt.privacy_domain_id AND m.module_installation_id=installation_id
   AND m.lifecycle_operation_id=receipt.operation_id AND m.aggregate_version=(member->>'5')::bigint
   AND m.module_version_id=encode(decode(member->'3'->>'bytes','hex'),'hex')::uuid;
  SELECT * INTO STRICT old_version FROM control.module_version v
   WHERE v.module_version_id=encode(decode(member->'2'->>'bytes','hex'),'hex')::uuid;
  SELECT * INTO STRICT new_version FROM control.module_version v WHERE v.module_version_id=installation.module_version_id;
  SELECT * INTO STRICT old_config FROM control.module_configuration_generation c WHERE c.participant_id=receipt.participant_id
   AND c.privacy_domain_id=receipt.privacy_domain_id AND c.module_installation_id=installation_id
   AND c.generation_id=encode(decode(member->'6'->>'bytes','hex'),'hex')::uuid AND c.generation=(member->>'8')::bigint;
  SELECT * INTO STRICT new_config FROM control.module_configuration_generation c WHERE c.participant_id=receipt.participant_id
   AND c.privacy_domain_id=receipt.privacy_domain_id AND c.module_installation_id=installation_id
   AND c.generation_id=encode(decode(member->'7'->>'bytes','hex'),'hex')::uuid AND c.generation=(member->>'9')::bigint;
  before_projection:=jsonb_build_object('0',old_version.module_id,'1',old_version.semantic_version,
   '2',openpc.business_bytes(old_version.manifest_digest),'3',member->'10'->'3',
   '4',openpc.business_bytes(old_config.configuration_digest),'5','ENABLED','6',1,'7',old_config.generation,'8',1,
   '9',member->'10'->'9','10',openpc.business_bytes(old_version.manifest_digest));
  after_projection:=jsonb_build_object('0',new_version.module_id,'1',new_version.semantic_version,
   '2',openpc.business_bytes(new_version.manifest_digest),'3',openpc.business_bytes(installation.admission_dependency_digest),
   '4',openpc.business_bytes(new_config.configuration_digest),'5','ENABLED','6',1,'7',new_config.generation,'8',1,
   '9',openpc.business_bytes(evaluation.result_digest),'10',openpc.business_bytes(new_version.manifest_digest));
  IF member->'10' IS DISTINCT FROM before_projection OR member->'11' IS DISTINCT FROM after_projection
   OR NOT openpc.module_enabled_provenance(receipt.participant_id,receipt.privacy_domain_id,installation_id,
     (member->>'4')::bigint,prior_operation,before_projection)
   OR installation.state<>'ENABLED' OR old_config.active OR NOT new_config.active
   OR old_config.generation_id=new_config.generation_id OR old_version.module_version_id=new_version.module_version_id
   OR old_version.module_id IS DISTINCT FROM prior_module OR new_version.module_id IS DISTINCT FROM prior_module
   OR old_version.manifest_digest=new_version.manifest_digest OR new_version.release_payload_cbor IS NULL
   OR old_version.release_payload_cbor IS NULL
   OR string_to_array(new_version.semantic_version,'.')::numeric[]<=string_to_array(old_version.semantic_version,'.')::numeric[]
   OR installation.desired_manifest_digest IS DISTINCT FROM new_version.manifest_digest
   OR installation.active_manifest_digest IS DISTINCT FROM new_version.manifest_digest
   OR installation.lifecycle_evaluation_digest IS DISTINCT FROM evaluation.result_digest
   OR new_config.configuration_digest<>sha256(new_config.configuration_cbor)
   OR new_config.configuration_cbor<>decode('a0','hex')
   OR installation.authority_epoch::text IS DISTINCT FROM (convert_from(receipt.authority_snapshot,'UTF8')::jsonb->'authorities'->0->>'authorityEpoch')
   OR installation.delegation_epoch::text IS DISTINCT FROM (convert_from(receipt.authority_snapshot,'UTF8')::jsonb->'authorities'->0->>'delegationEpoch')
   OR EXISTS(SELECT 1 FROM control.module_configuration_generation c WHERE c.participant_id=receipt.participant_id
     AND c.privacy_domain_id=receipt.privacy_domain_id AND c.module_installation_id=installation_id
     AND c.active AND c.generation_id<>new_config.generation_id)
  THEN RAISE EXCEPTION 'DATA-6021-MODULE-SUCCESSOR-STATE'; END IF;
  descriptor:=jsonb_build_object('targetRef','urn:openpc:resource:'||installation_id::text,'moduleId',prior_module,
   'expectedRevision',member->>'4','currentVersion',old_version.semantic_version,
   'currentManifestDigest','sha256:'||encode(old_version.manifest_digest,'hex'),'currentGeneration',member->>'8',
   'successorVersion',new_version.semantic_version,'successorManifestDigest','sha256:'||encode(new_version.manifest_digest,'hex'));
  IF candidate.candidate_document->'members'->member_count IS DISTINCT FROM descriptor
  THEN RAISE EXCEPTION 'DATA-6021-MODULE-SUCCESSOR-REVIEW'; END IF;
  IF installation_id=receipt.aggregate_id THEN
   anchor_count:=anchor_count+1;
   IF (member->>'4')::bigint<>receipt.before_revision OR (member->>'5')::bigint<>receipt.after_revision
   THEN RAISE EXCEPTION 'DATA-6021-MODULE-SUCCESSOR-ANCHOR'; END IF;
   previous_metadata:='{}'::jsonb;
   SELECT * INTO prior_transition FROM control.module_successor_transition t WHERE t.participant_id=receipt.participant_id
    AND t.privacy_domain_id=receipt.privacy_domain_id AND t.operation_id=prior_operation;
   IF FOUND THEN previous_metadata:=jsonb_build_object('11',openpc.business_bytes(prior_transition.members_digest),
    '12',openpc.business_bytes(prior_transition.preservation_digest),'13',openpc.business_bytes(prior_transition.comparison_digest),
    '14',openpc.business_bytes(prior_transition.source_digest),'15',openpc.business_bytes(prior_transition.successor_digest)); END IF;
   anchor_before:=before_projection||previous_metadata;
   anchor_after:=after_projection||metadata;
  END IF;
  member_count:=member_count+1;
 END LOOP;
 IF anchor_count<>1 OR openpc.business_cbor(receipt.before_state_preimage)->8 IS DISTINCT FROM anchor_before
  OR openpc.business_cbor(receipt.after_state_preimage)->8 IS DISTINCT FROM anchor_after
  OR EXISTS(SELECT 1 FROM control.module_installation consumer JOIN control.module_version consumer_version USING(module_version_id)
    JOIN control.module_dependency d ON d.consumer_module_version_id=consumer.module_version_id
    WHERE consumer.participant_id=receipt.participant_id AND consumer.privacy_domain_id=receipt.privacy_domain_id
     AND consumer.state='ENABLED' AND NOT EXISTS(SELECT 1 FROM control.module_installation provider
      JOIN control.module_version provider_version USING(module_version_id)
      JOIN control.module_capability capability USING(module_version_id)
      WHERE provider.participant_id=consumer.participant_id AND provider.privacy_domain_id=consumer.privacy_domain_id
       AND provider.state='ENABLED' AND provider_version.module_id=d.provider_module_id
       AND provider_version.semantic_version=d.semantic_version AND provider_version.manifest_digest=d.provider_manifest_digest
       AND provider.active_manifest_digest=provider_version.manifest_digest AND capability.capability_id=d.capability_id))
 THEN RAISE EXCEPTION 'DATA-6021-MODULE-SUCCESSOR-CLOSURE'; END IF;
END $$;
REVOKE ALL ON FUNCTION openpc.check_module_successor_state(control.audit_occurrence) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.check_module_successor_state(control.audit_occurrence)
 TO openpc_control_runtime,openpc_control_platform_runtime;
GRANT UPDATE (module_version_id,desired_manifest_digest,admission_dependency_digest)
 ON control.module_installation TO openpc_control_runtime,openpc_control_platform_runtime;

CREATE OR REPLACE FUNCTION openpc.check_module_successor_commit()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE receipt control.audit_occurrence%ROWTYPE;
BEGIN
 SELECT * INTO STRICT receipt FROM control.audit_occurrence a WHERE a.participant_id=NEW.participant_id
  AND a.privacy_domain_id=NEW.privacy_domain_id AND a.operation_id=NEW.operation_id
  AND a.catalog_operation_id='MOD-OP-UPGRADE' AND a.aggregate_type='module-registration';
 PERFORM openpc.check_module_successor_state(receipt);
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS module_successor_commit ON control.module_successor_transition;
CREATE CONSTRAINT TRIGGER module_successor_commit AFTER INSERT ON control.module_successor_transition
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.check_module_successor_commit();
REVOKE ALL ON FUNCTION openpc.check_module_successor_commit() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.check_module_successor_commit() TO openpc_control_runtime,openpc_control_platform_runtime;
`;

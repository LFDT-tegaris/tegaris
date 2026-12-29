import { factArtifactUpdateOperation } from '../../../../packages/security-kernel/src/fact-types.ts';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.ts';

/** The existing governed assignment protocol, restricted to the app's Fact
 * producer. Authentication and current permission are rechecked at admission. */
export const factProducerAssignmentGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_fact_producer_assignment()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE envelope control.authority_envelope; proposal jsonb; scope jsonb;
BEGIN
 IF TG_OP='UPDATE' AND '${factArtifactUpdateOperation.actionIntentId}'=ANY(OLD.action_intent_ids)
  AND (to_jsonb(NEW)-'state'-'row_version'-'updated_at'-'last_mutation_operation_id') IS DISTINCT FROM
      (to_jsonb(OLD)-'state'-'row_version'-'updated_at'-'last_mutation_operation_id')
 THEN RAISE EXCEPTION '${onboardingErrors.invalidAssignment}-FACT-PRODUCER-IMMUTABLE'; END IF;
 IF NOT ('${factArtifactUpdateOperation.actionIntentId}'=ANY(NEW.action_intent_ids))
  OR NEW.state NOT IN ('ACTIVE','SUSPENDED') THEN RETURN NEW; END IF;
 PERFORM openpc.assert_request_context(true);
 IF NEW.action_intent_ids<>ARRAY['${factArtifactUpdateOperation.actionIntentId}']::text[]
  OR cardinality(NEW.runtime_capability_ids)<>0 OR NEW.role_id IS NOT NULL
  OR NEW.authority_group_id IS NOT NULL OR NEW.onward_delegation_depth<>0
  OR NEW.maker_checker_required OR NEW.step_up_required
  OR cardinality(NEW.privacy_domain_ids)<>1
  OR NEW.privacy_domain_ids[1] IS DISTINCT FROM openpc.current_privacy_domain_id()::text
  OR NOT isfinite(lower(NEW.valid_during)) OR NOT isfinite(upper(NEW.valid_during))
 THEN RAISE EXCEPTION '${onboardingErrors.invalidAssignment}-FACT-PRODUCER-SCOPE'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.principal subject JOIN control.credential credential
   ON credential.participant_id=subject.participant_id AND credential.principal_id=subject.principal_id
   WHERE subject.participant_id=NEW.participant_id AND subject.principal_id=NEW.principal_id
    AND subject.kind='WORKLOAD' AND subject.state='ACTIVE'
    AND credential.kind='WORKLOAD_MTLS' AND credential.state='ACTIVE'
    AND credential.valid_from<=clock_timestamp() AND credential.valid_until>clock_timestamp())
 THEN RAISE EXCEPTION '${onboardingErrors.invalidAssignment}-FACT-PRODUCER-SUBJECT'; END IF;
 SELECT * INTO STRICT envelope FROM control.authority_envelope
  WHERE participant_id=NEW.participant_id AND authority_envelope_id=NEW.authority_envelope_id;
 IF envelope.representation<>'TYPED_V1' OR envelope.state<>'ACTIVE'
  OR envelope.delegation_epoch<>NEW.delegation_epoch
  OR NOT openpc.runtime_envelope_ceiling_current(NEW.authority_envelope_id)
 THEN RAISE EXCEPTION '${onboardingErrors.invalidAssignment}-FACT-PRODUCER-PARENT'; END IF;
 proposal:=openpc.business_cbor(envelope.semantic_cbor);
 scope:=jsonb_build_object('1',jsonb_build_object('1',jsonb_build_array(openpc.business_uuid(NEW.participant_id)),
   '2',jsonb_build_array(openpc.business_uuid(NEW.privacy_domain_ids[1]::uuid)),
   '3',to_jsonb(NEW.resource_ids),'4','[]'::jsonb,'5','[]'::jsonb,
   '6',to_jsonb(NEW.risk_classes),'7',to_jsonb(NEW.action_intent_ids)),
  '2',jsonb_build_object('1','[]'::jsonb,'2','[]'::jsonb,'3','[]'::jsonb,
   '4','[]'::jsonb,'5','[]'::jsonb,'6','[]'::jsonb,'7','[]'::jsonb),
  '3',extract(epoch FROM lower(NEW.valid_during))*1000000000,
  '4',extract(epoch FROM upper(NEW.valid_during))*1000000000,'5',0,'6',0,'7',0);
 IF cardinality(NEW.resource_ids)=0
  OR NOT openpc.fact_producer_ceiling_facet_valid(scope->'1',NEW.participant_id,NEW.privacy_domain_ids[1]::uuid)
  OR NOT openpc.runtime_scope_within_ceiling(scope,proposal->'8')
  OR NOT openpc.runtime_scope_within_ceiling(scope,proposal->'9')
 THEN RAISE EXCEPTION '${onboardingErrors.invalidAssignment}-FACT-PRODUCER-BOUNDS'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER fact_producer_assignment_scope BEFORE INSERT OR UPDATE ON control.assignment
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_fact_producer_assignment();

CREATE OR REPLACE FUNCTION openpc.require_fact_producer_assignment_origin()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE candidate control.mutation_candidate; permission jsonb; expected jsonb;
BEGIN
 IF NOT ('${factArtifactUpdateOperation.actionIntentId}'=ANY(NEW.action_intent_ids)) THEN RETURN NULL; END IF;
 candidate:=openpc.runtime_authority_origin_candidate(NEW.participant_id,NEW.privacy_domain_ids[1]::uuid,
  'assignment',NEW.assignment_id,NEW.last_mutation_operation_id);
 permission:=jsonb_build_object('participantId',NEW.participant_id::text,'privacyDomainIds',to_jsonb(NEW.privacy_domain_ids),
  'actionIntentIds',to_jsonb(NEW.action_intent_ids),'capabilityIds','[]'::jsonb,
  'resourceIds',to_jsonb(NEW.resource_ids),'riskClasses',to_jsonb(NEW.risk_classes),
  'validFrom',to_char(lower(NEW.valid_during) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'validUntil',to_char(upper(NEW.valid_during) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'makerCheckerRequired',false,'stepUpRequired',false,'onwardDelegationDepth',0);
 IF NEW.scope_digest<>sha256(convert_to(openpc.signing_canonical_json(permission),'UTF8'))
 THEN RAISE EXCEPTION '${onboardingErrors.invalidAssignment}-FACT-PRODUCER-DIGEST'; END IF;
 expected:=permission||jsonb_build_object('assignmentId',NEW.assignment_id::text,'id',NEW.assignment_id::text,
  'principalId',NEW.principal_id::text,'authorityEnvelopeId',NEW.authority_envelope_id::text,
  'state','ACTIVE','delegationEpoch','0','scopeDigest','sha256:'||encode(NEW.scope_digest,'hex'));
 IF NOT candidate.candidate_document ? 'capabilityIds' THEN expected:=expected-'capabilityIds'; END IF;
 IF candidate.candidate_document IS DISTINCT FROM expected
  OR candidate.maker_principal_id<>NEW.created_by_principal_id
  OR candidate.action_intent_id<>'${onboardingActions.createMember}'
 THEN RAISE EXCEPTION '${onboardingErrors.invalidMutationAuthority}-FACT-PRODUCER-ORIGIN'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER fact_producer_assignment_origin AFTER INSERT ON control.assignment
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openpc.require_fact_producer_assignment_origin();
REVOKE ALL ON FUNCTION openpc.guard_fact_producer_assignment(),openpc.require_fact_producer_assignment_origin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.guard_fact_producer_assignment(),openpc.require_fact_producer_assignment_origin()
 TO openpc_control_runtime,openpc_control_platform_runtime;
`;

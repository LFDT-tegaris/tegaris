/** Compact retained provenance, including a non-anchor member of one receipt.
 * This grants no permission and never substitutes for current release trust. */
export const moduleSuccessorProvenanceSql = `
CREATE OR REPLACE FUNCTION openpc.module_enabled_provenance(
 participant uuid,privacy uuid,installation uuid,revision bigint,operation uuid,projection jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
 SELECT EXISTS(SELECT 1 FROM control.audit_occurrence a
  JOIN control.evidence_record e USING(participant_id,privacy_domain_id,receipt_id)
  WHERE a.participant_id=participant AND a.privacy_domain_id=privacy AND a.operation_id=operation
   AND a.aggregate_type='module-registration' AND a.after_existence=1
   AND a.receipt_digest=sha256(a.receipt_cbor) AND e.receipt_digest=a.receipt_digest
   AND ((a.catalog_operation_id='MOD-OP-ENABLE' AND a.aggregate_id=installation
     AND a.after_revision=revision AND openpc.business_cbor(a.after_state_preimage)->8=projection)
    OR (a.catalog_operation_id='MOD-OP-UPGRADE' AND EXISTS(
     SELECT 1 FROM control.module_successor_transition t,
      LATERAL jsonb_array_elements(openpc.business_cbor(t.members_cbor)) member
     WHERE t.participant_id=participant AND t.privacy_domain_id=privacy AND t.operation_id=operation
      AND t.members_digest=sha256(t.members_cbor)
      AND openpc.business_cbor(a.after_state_preimage)->8->'11'=openpc.business_bytes(t.members_digest)
      AND member->'1'=openpc.business_uuid(installation) AND member->>'5'=revision::text
      AND member->'11'=projection))))
$$;
REVOKE ALL ON FUNCTION openpc.module_enabled_provenance(uuid,uuid,uuid,bigint,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.module_enabled_provenance(uuid,uuid,uuid,bigint,uuid,jsonb)
 TO openpc_control_runtime,openpc_control_platform_runtime,openpc_control_worker;
`;

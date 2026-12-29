import { configurationErrorCodes } from '../persistence/types.ts';
import { factArtifactUpdateOperation } from '../../../../../packages/security-kernel/src/fact-types.ts';

/** Read only, narrowly scoped row locks for Fact Bridge's SELECT-only role.
 * These provide custody; Identity authentication and Fact semantics are separate. */
export const ptvSourceReadGuardsSql = `
-- The non-login source owner reads the current module-generation metadata
-- inside lock_ptv_profile_source; the caller retains its separate payload checks.
${['module_installation', 'module_configuration_generation']
  .map((table) => `
DROP POLICY IF EXISTS ptv_module_source_read ON control.${table};
CREATE POLICY ptv_module_source_read ON control.${table} FOR SELECT TO openpc_control_owner
 USING(openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id()='${factArtifactUpdateOperation.actionIntentId}');`)
  .join('\n')}
CREATE OR REPLACE FUNCTION openpc.lock_ptv_source_target(target uuid)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE value text;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'${factArtifactUpdateOperation.actionIntentId}' OR target IS NULL
 THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-PTV-SOURCE-CONTEXT'; END IF;
 SELECT state INTO STRICT value FROM control.runtime_target
 WHERE participant_id=openpc.current_participant_id() AND privacy_domain_id=openpc.current_privacy_domain_id()
  AND runtime_target_id=target FOR SHARE;
 RETURN value;
END $$;
ALTER FUNCTION openpc.lock_ptv_source_target(uuid) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.lock_ptv_source_target(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.lock_ptv_source_target(uuid) TO openpc_control_reader;

DROP POLICY IF EXISTS ptv_method_source_read ON control.contract_method_policy;
CREATE POLICY ptv_method_source_read ON control.contract_method_policy FOR SELECT TO openpc_control_owner
 USING(openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id()='${factArtifactUpdateOperation.actionIntentId}');
DROP POLICY IF EXISTS ptv_method_source_lock ON control.contract_method_policy;
CREATE POLICY ptv_method_source_lock ON control.contract_method_policy FOR UPDATE TO openpc_control_owner
 USING(openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
  AND openpc.current_action_intent_id()='${factArtifactUpdateOperation.actionIntentId}') WITH CHECK(false);

CREATE OR REPLACE FUNCTION openpc.lock_ptv_source_method(method uuid,binding uuid,policy text)
RETURNS TABLE(binding_revision bigint,method_revision bigint,chain_id text,network_id text,genesis_digest text,contract_address text,
 canonical_signature text,selector text,ptv_receiver_rule jsonb,
 ptv_recipient_policy jsonb,abi_digest text,canonical_abi jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog SET row_security=on AS $$
DECLARE parent record;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id()<>'${factArtifactUpdateOperation.actionIntentId}' OR method IS NULL OR binding IS NULL
  OR policy IS NULL OR policy !~ '^sha256:[0-9a-f]{64}$'
 THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-PTV-SOURCE-CONTEXT'; END IF;
 -- Reuse the existing binding/ABI/logical-contract owner, including quarantine.
 SELECT * INTO STRICT parent FROM openpc.lock_fact_contract_binding(binding);
 -- Registration provenance records creation history and may be NULL before
 -- the first policy exists. The verified runtime candidate binds its original
 -- policy; this read-only owner resolves the exact governed resource instead.
 -- Keep the installed return signature; its retired receiver slot is always NULL.
 RETURN QUERY SELECT parent.binding_revision,m.revision,parent.chain_id,parent.network_id,parent.genesis_digest,parent.contract_address,
 m.canonical_signature,m.selector,NULL::jsonb,m.ptv_recipient_policy,a.abi_digest,a.canonical_abi
 FROM control.contract_method_policy m JOIN control.abi_artifact a
  ON a.participant_id=m.participant_id AND a.privacy_domain_id=m.privacy_domain_id AND a.abi_artifact_id=m.abi_artifact_id
 WHERE m.participant_id=openpc.current_participant_id() AND m.privacy_domain_id=openpc.current_privacy_domain_id()
  AND m.contract_method_policy_id=method AND m.runtime_binding_id=binding AND m.abi_artifact_id=parent.abi_artifact_id
  AND m.state='ACTIVE' AND m.effect='WRITE' AND m.ptv_recipient_policy IS NOT NULL AND m.ptv_receiver_rule IS NULL
 FOR SHARE OF m,a;
 IF NOT FOUND THEN RAISE EXCEPTION '${configurationErrorCodes.invalidContract}-PTV-SOURCE-METHOD'; END IF;
END $$;
ALTER FUNCTION openpc.lock_ptv_source_method(uuid,uuid,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.lock_ptv_source_method(uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.lock_ptv_source_method(uuid,uuid,text) TO openpc_control_reader;
`;

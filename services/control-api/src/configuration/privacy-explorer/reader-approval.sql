-- The reviewed profile is scoped by the caller's existing transaction context.
-- It approves a caller and mapping only. Module and user checks remain separate.
DROP POLICY IF EXISTS explorer_reader_lookup ON control.privacy_explorer_profile;
CREATE POLICY explorer_reader_lookup ON control.privacy_explorer_profile FOR SELECT TO openpc_control_owner
 USING (openpc.matches_participant(participant_id) AND openpc.matches_privacy(privacy_domain_id)
        AND profile->>'kind'='OPENOS_READER_V1');

CREATE OR REPLACE FUNCTION openpc.explorer_reader_deadline(
 p_environment text,p_digest text,p_target uuid,p_chain text,p_client text,p_callback text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog AS $$
DECLARE deadline bigint;
BEGIN
 PERFORM openpc.assert_request_context(true);
 IF openpc.current_action_intent_id() IS DISTINCT FROM 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'
    OR current_setting('transaction_isolation')<>'read committed' THEN RETURN NULL; END IF;
 SELECT CASE WHEN count(*)=1 THEN floor(extract(epoch FROM min((profile->>'maximumDeadlineAt')::timestamptz))*1000)::bigint END
 INTO deadline FROM control.privacy_explorer_profile
 WHERE participant_id=openpc.current_participant_id() AND privacy_domain_id=openpc.current_privacy_domain_id()
   AND state='REGISTERED' AND revocation_operation_id IS NULL
   AND profile->>'kind'='OPENOS_READER_V1'
   AND profile->>'participantId'=participant_id::text AND profile->>'privacyDomainId'=privacy_domain_id::text
   AND profile->>'environment'=p_environment AND profile->>'deploymentDigest'=p_digest
   AND profile->>'targetId'=p_target::text AND profile->>'chainId'=p_chain
   AND profile->>'clientId'=p_client AND profile->>'callback'=p_callback
   AND (profile->>'maximumDeadlineAt')::timestamptz>clock_timestamp();
 RETURN deadline;
END $$;
ALTER FUNCTION openpc.explorer_reader_deadline(text,text,uuid,text,text,text) OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.explorer_reader_deadline(text,text,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.explorer_reader_deadline(text,text,uuid,text,text,text) TO openpc_control_reader;

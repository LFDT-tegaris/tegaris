/** The local installer owns root creation. Identity can only advance its two
 * exact operator enrollment records after validating their proofs. */
export const platformInitialGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_platform_initial_installation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-TRUST-IMMUTABLE'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper) THEN
  RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-INSTALLER';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'PREPARING' OR NEW.activated_at IS NOT NULL OR NEW.expires_at<=clock_timestamp() THEN
   RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-TRUST-STATE';
  END IF;
 ELSE
  IF (to_jsonb(NEW)-'state'-'activated_at') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'activated_at')
   OR OLD.state<>'PREPARING' OR NEW.state NOT IN ('ACTIVE','CANCELLED') THEN
   RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-TRUST-IMMUTABLE';
  END IF;
  IF NEW.state='ACTIVE' AND (NEW.expires_at<=clock_timestamp() OR
   (SELECT count(*) FROM control.platform_initial_operator o WHERE o.installation_id=NEW.installation_id AND o.state='ENROLLED')<>2 OR
   NOT EXISTS(SELECT 1 FROM control.foundation_policy policy
     WHERE policy.installation_id=NEW.installation_id AND policy.participant_id=NEW.participant_id
       AND policy.state='PENDING' AND policy.semantic_digest=decode(current_setting('openpc.initial_confirmation_digest',true),'hex')) OR
   (SELECT count(DISTINCT c.principal_id) FROM control.platform_initial_confirmation c
     JOIN control.platform_initial_operator o ON o.installation_id=c.installation_id AND o.participant_id=c.participant_id
       AND o.principal_id=c.principal_id AND o.credential_id=c.credential_id AND o.state='ENROLLED'
     WHERE c.installation_id=NEW.installation_id
       AND c.intent_digest=decode(current_setting('openpc.initial_confirmation_digest',true),'hex'))<>2 OR
   EXISTS(SELECT 1 FROM control.platform_initial_operator o JOIN control.session s ON s.session_id=o.session_id
     WHERE o.installation_id=NEW.installation_id AND s.state='ACTIVE') OR
   NOT EXISTS(SELECT 1 FROM control.platform_context p WHERE p.platform_context_id=NEW.platform_context_id AND p.state='ACTIVE') OR
   EXISTS(SELECT 1 FROM control.platform_initial_operator o
    WHERE o.installation_id=NEW.installation_id AND NOT EXISTS(
     SELECT 1 FROM control.principal p JOIN control.credential c ON c.participant_id=p.participant_id
       AND c.principal_id=p.principal_id AND c.credential_id=o.credential_id AND c.kind='WEBAUTHN' AND c.state='ACTIVE'
     JOIN control.assignment a ON a.participant_id=p.participant_id AND a.principal_id=p.principal_id
       AND a.state='ACTIVE' AND a.valid_during @> clock_timestamp()
     JOIN control.authority_envelope e ON e.participant_id=a.participant_id AND e.authority_envelope_id=a.authority_envelope_id
       AND e.platform_context_id=NEW.platform_context_id AND e.state='ACTIVE'
       AND e.semantic_digest=sha256(e.semantic_cbor) AND octet_length(e.cose_sign1)>0
     WHERE p.participant_id=o.participant_id AND p.principal_id=o.principal_id AND p.state='ACTIVE'
    ))) THEN
   RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-TRUST-INCOMPLETE';
  END IF;
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS platform_initial_installation_guard ON control.platform_initial_installation;
CREATE TRIGGER platform_initial_installation_guard BEFORE INSERT OR UPDATE OR DELETE ON control.platform_initial_installation
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_platform_initial_installation();

CREATE OR REPLACE FUNCTION openpc.guard_platform_initial_operator()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-OPERATOR-IMMUTABLE'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'PENDING' OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper) THEN
   RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-INSTALLER';
  END IF;
 ELSE
  IF (NEW.installation_id,NEW.participant_id,NEW.principal_id)
   IS DISTINCT FROM (OLD.installation_id,OLD.participant_id,OLD.principal_id)
   OR current_user<>'openpc_platform_initial_runtime'
   OR NOT ((OLD.state='PENDING' AND NEW.state='PROVED') OR
     (OLD.state='PROVED' AND NEW.state='PROVED' AND OLD.session_id IS DISTINCT FROM NEW.session_id) OR
     (OLD.state='ENROLLED' AND NEW.state='ENROLLED' AND OLD.session_id IS DISTINCT FROM NEW.session_id
       AND OLD.credential_id=NEW.credential_id AND OLD.enrolled_at=NEW.enrolled_at) OR
     (OLD.state='ENROLLED' AND NEW.state='ENROLLED' AND OLD.session_id=NEW.session_id
       AND OLD.credential_id IS DISTINCT FROM NEW.credential_id AND OLD.enrolled_at<NEW.enrolled_at
       AND OLD.proved_at=NEW.proved_at AND OLD.oidc_proof=NEW.oidc_proof
       AND OLD.session_custody_digest=NEW.session_custody_digest) OR
     (OLD.state='PROVED' AND NEW.state='ENROLLED' AND OLD.session_id=NEW.session_id
       AND OLD.proved_at=NEW.proved_at AND OLD.oidc_proof=NEW.oidc_proof
       AND OLD.session_custody_digest=NEW.session_custody_digest)) THEN
   RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-OPERATOR-TRANSITION';
  END IF;
  IF OLD.state='PENDING' AND jsonb_array_length(NEW.oidc_proof)<>1 OR
    OLD.state IN ('PROVED','ENROLLED') AND NEW.state=OLD.state AND OLD.session_id IS DISTINCT FROM NEW.session_id AND
     (jsonb_array_length(NEW.oidc_proof)<>jsonb_array_length(OLD.oidc_proof)+1 OR
      NEW.oidc_proof-(jsonb_array_length(NEW.oidc_proof)-1) IS DISTINCT FROM OLD.oidc_proof) THEN
   RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-OPERATOR-EVIDENCE';
  END IF;
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS platform_initial_operator_guard ON control.platform_initial_operator;
CREATE TRIGGER platform_initial_operator_guard BEFORE INSERT OR UPDATE OR DELETE ON control.platform_initial_operator
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_platform_initial_operator();
`;

export const platformInitialConfirmationGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_platform_initial_confirmation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF TG_OP<>'INSERT' OR current_user<>'openpc_platform_initial_runtime' OR NOT EXISTS(
  SELECT 1 FROM control.platform_initial_operator o
   JOIN control.platform_initial_installation i ON i.installation_id=o.installation_id
   JOIN control.mfa_challenge m ON m.mfa_challenge_id=NEW.challenge_id AND m.participant_id=o.participant_id
    AND m.principal_id=o.principal_id AND m.session_id=o.session_id AND m.signer_credential_id=o.credential_id
    AND m.resource_digest=NEW.intent_digest AND m.challenge_digest=sha256(convert_to(NEW.challenge,'UTF8'))
    AND m.action_intent_id='ACT-IDENTITY_UPDATE_STEP_UP-V1' AND m.consumed_at IS NOT NULL
   WHERE o.installation_id=NEW.installation_id AND o.participant_id=NEW.participant_id
    AND o.principal_id=NEW.principal_id AND o.state='ENROLLED' AND o.credential_id=NEW.credential_id
    AND i.state='PREPARING' AND i.expires_at>clock_timestamp()
 ) THEN RAISE EXCEPTION 'PC-AUTH-0005-INITIAL-CONFIRMATION'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS platform_initial_confirmation_guard ON control.platform_initial_confirmation;
CREATE TRIGGER platform_initial_confirmation_guard BEFORE INSERT OR UPDATE OR DELETE ON control.platform_initial_confirmation
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_platform_initial_confirmation();
`;

export const platformInitialConfirmationGrantsSql = `
GRANT SELECT,INSERT ON control.platform_initial_confirmation TO openpc_platform_initial_runtime;
GRANT SELECT ON control.mfa_challenge TO openpc_platform_initial_runtime;
DROP POLICY IF EXISTS platform_initial_challenge_read ON control.mfa_challenge;
CREATE POLICY platform_initial_challenge_read ON control.mfa_challenge FOR SELECT TO openpc_platform_initial_runtime
 USING(openpc.matches_participant(participant_id));
`;

export const platformInitialContextReadGrantsSql = `
GRANT SELECT(installation_id,participant_id,platform_context_id,state,document,semantic_cbor,semantic_digest,cose_sign1) ON control.platform_initial_installation
 TO openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;
GRANT SELECT(installation_id,participant_id,principal_id,state,credential_id) ON control.platform_initial_operator
 TO openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;
`;

export const platformInitialGrantsSql = `
GRANT USAGE ON SCHEMA control,openpc TO openpc_platform_initial_runtime;
GRANT SELECT,UPDATE ON control.platform_initial_installation TO openpc_platform_initial_runtime;
GRANT SELECT,UPDATE ON control.platform_initial_operator TO openpc_platform_initial_runtime;
GRANT EXECUTE ON FUNCTION openpc.matches_participant(uuid) TO openpc_platform_initial_runtime;
GRANT EXECUTE ON FUNCTION openpc.current_participant_id(),openpc.require_uuid_setting(text) TO openpc_platform_initial_runtime;
`;

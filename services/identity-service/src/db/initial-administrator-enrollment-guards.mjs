/** Initial enrollment keeps the verified OIDC time and selected context immutable. */
export const initialAdministratorEnrollmentGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_session_oidc_authentication_time()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NEW.oidc_authenticated_at IS DISTINCT FROM OLD.oidc_authenticated_at THEN
  RAISE EXCEPTION 'PC-AUTH-0002-OIDC-AUTHENTICATION-TIME';
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION openpc.guard_initial_enrollment_privacy()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,control AS $$
BEGIN
 IF NEW.initial_privacy_domain_id IS DISTINCT FROM OLD.initial_privacy_domain_id THEN
  RAISE EXCEPTION 'PC-AUTH-0002-ENROLLMENT-PRIVACY';
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS session_oidc_authentication_time_immutable ON control.session;
CREATE TRIGGER session_oidc_authentication_time_immutable BEFORE UPDATE ON control.session
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_session_oidc_authentication_time();
DROP TRIGGER IF EXISTS initial_enrollment_privacy_immutable ON control.webauthn_enrollment;
CREATE TRIGGER initial_enrollment_privacy_immutable BEFORE UPDATE ON control.webauthn_enrollment
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_initial_enrollment_privacy();
`;

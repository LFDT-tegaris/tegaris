-- Service database roles only; no application accounts.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_identity_runtime') THEN
    CREATE ROLE openpc_identity_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    GRANT openpc_control_runtime TO openpc_identity_runtime;
  END IF;
END $$;
ALTER ROLE openpc_identity_runtime PASSWORD :'identity_password';
GRANT EXECUTE ON FUNCTION openpc.runtime_credential_rotation_ready(uuid) TO openpc_identity_runtime;
GRANT openpc_signing_continuation_issuer TO openpc_identity_runtime;
GRANT openpc_identity_binding_resolver TO openpc_identity_runtime WITH INHERIT FALSE, SET TRUE;
GRANT openpc_explorer_identity TO openpc_identity_runtime WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
REVOKE EXECUTE ON FUNCTION openpc.explorer_cohort_deadline(text,text) FROM openpc_explorer_identity;
GRANT EXECUTE ON FUNCTION openpc.explorer_reader_deadline(text,text,uuid,text,text,text) TO openpc_explorer_identity;
GRANT openpc_platform_initial_runtime TO openpc_identity_runtime WITH INHERIT FALSE, SET TRUE;
GRANT EXECUTE ON FUNCTION openpc.current_participant_id(),openpc.require_uuid_setting(text) TO openpc_platform_initial_runtime;
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_participant_runtime') THEN
    CREATE ROLE openpc_participant_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    GRANT openpc_control_runtime TO openpc_participant_runtime;
  END IF;
END $$;
ALTER ROLE openpc_participant_runtime PASSWORD :'participant_password';
GRANT openpc_control_platform_runtime TO openpc_participant_runtime;
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_configuration_runtime') THEN
    CREATE ROLE openpc_configuration_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    GRANT openpc_control_runtime TO openpc_configuration_runtime;
  END IF;
END $$;
ALTER ROLE openpc_configuration_runtime PASSWORD :'api_password';
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_runtime_source_legacy') THEN
    CREATE ROLE openpc_runtime_source_legacy NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    COMMENT ON ROLE openpc_runtime_source_legacy IS 'openpc:runtime-artifact-source:legacy-unproven:v1';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_local_control_worker') THEN
    CREATE ROLE openpc_local_control_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    GRANT openpc_control_worker TO openpc_local_control_worker;
    -- Initial host trust only. Existing unknown logins are never enrolled or
    -- downgraded by migrations, including after a per-database restore.
    GRANT openpc_runtime_source_legacy TO openpc_local_control_worker WITH ADMIN FALSE, INHERIT FALSE, SET FALSE;
  END IF;
END $$;
ALTER ROLE openpc_local_control_worker PASSWORD :'worker_password';
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_source_control_reader') THEN
    CREATE ROLE openpc_source_control_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    GRANT openpc_control_reader TO openpc_source_control_reader;
  END IF;
END $$;
ALTER ROLE openpc_source_control_reader PASSWORD :'source_password';
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_policy_runtime') THEN
    CREATE ROLE openpc_policy_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    GRANT openpc_control_runtime TO openpc_policy_runtime;
  END IF;
END $$;
ALTER ROLE openpc_policy_runtime PASSWORD :'policy_password';

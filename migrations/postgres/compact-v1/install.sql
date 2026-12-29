-- Only an empty control database or an exact repeat of this package is supported.
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
DO $$
BEGIN
  IF current_database()<>'openpc_control' OR current_user<>'openpc_control'
     OR (SELECT oid FROM pg_roles WHERE rolname=current_user)<>10
     OR current_setting('server_version_num')<>'180006' OR current_setting('server_encoding')<>'UTF8' THEN
    RAISE EXCEPTION 'Expected the local openpc_control database on PostgreSQL 18.6 (UTF8)';
  END IF;
  IF NOT pg_try_advisory_xact_lock(hashtextextended('openpc:compact-control-v1',0)) THEN
    RAISE EXCEPTION 'A control installation is already running';
  END IF;
END $$;

SELECT to_regclass('openpc_local.migration') IS NULL AS fresh \gset
\if :fresh
  DO $$
  BEGIN
    IF EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND nspname !~ '^pg_')
       OR EXISTS (SELECT FROM pg_roles WHERE oid>=16384)
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
       OR EXISTS (SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
       OR EXISTS (SELECT FROM pg_type WHERE typnamespace='public'::regnamespace)
       OR EXISTS (SELECT FROM pg_extension WHERE extname<>'plpgsql') THEN
      RAISE EXCEPTION 'A fresh control installation requires an empty database';
    END IF;
  END $$;
  \ir control.sql
  \ir expressions.sql
  SET LOCAL check_function_bodies = on;
  -- Explorer Identity tables precede the Control API functions that consume them.
  RESET ROLE;
  RESET search_path;
  \ir explorer/identity/0271_explorer_identity_storage.sql
  RESET ROLE;
  \ir explorer/identity/0272_module_successor_inventory_bound.sql
  RESET ROLE;
  \ir explorer/identity/0273_explorer_oidc_context.sql
  RESET ROLE;
  SET ROLE openpc_control_owner;
  \ir explorer/control-api/0268_explorer_cohort_read.sql
  RESET ROLE;
  SET ROLE openpc_control_owner;
  \ir explorer/control-api/0269_explorer_cohort_source.sql
  RESET ROLE;
  SET ROLE openpc_control_owner;
  \ir explorer/control-api/0270_operations_readiness_sources.sql
  RESET ROLE;
  SET ROLE openpc_control_owner;
  \ir explorer/control-api/0271_explorer_profile_ceiling.sql
  RESET ROLE;
  SET ROLE openpc_control_owner;
  \ir explorer/control-api/0272_explorer_reader_approval.sql
  \ir 0273_public_operations_source.sql
  RESET ROLE;
  SET LOCAL search_path = pg_catalog;
  INSERT INTO openpc_local.migration(path,sha256)
    VALUES ('/migrations/postgres/compact-v1/CHECKSUMS', :'package_digest');
\else
  LOCK TABLE openpc_local.migration IN SHARE ROW EXCLUSIVE MODE;
  SELECT (count(*)=1 AND bool_and(path='/migrations/postgres/compact-v1/CHECKSUMS' AND sha256=:'package_digest'))
    AS recognized FROM openpc_local.migration \gset
  \if :recognized
    -- Check an existing install before issuing any service grants.
    \ir verify.sql
  \else
    DO $$BEGIN RAISE EXCEPTION 'Unsupported control migration history. Use a fresh database or the matching installer.'; END$$;
  \endif
\endif
SET LOCAL ROLE openpc_control_owner;
SELECT openpc.assert_notification_completion_disposition_shared_owner();
RESET ROLE;
RESET search_path;

\i /setup/control-roles.sql
\i /setup/action-catalog.sql
\if :fresh
  \ir verify.sql
\endif

/** New local-test records pin their original lifetime. Existing signed rows are unchanged. */
export const testTtlWorkflowGuardsSql = String.raw`
CREATE OR REPLACE FUNCTION openpc.guard_test_workflow_duration()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE lifetime_ms bigint;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.duration_policy_digest IS DISTINCT FROM OLD.duration_policy_digest
    OR (OLD.duration_policy_digest IS NOT NULL AND NEW.expires_at>OLD.expires_at) THEN
   RAISE EXCEPTION 'PC-AUTH-0005-WORKFLOW-DURATION';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.duration_policy_digest IS NULL THEN RETURN NEW; END IF;
 lifetime_ms := CASE TG_TABLE_NAME
   WHEN 'mutation_candidate' THEN current_setting('openpc.test_candidate_ttl_ms',true)::bigint
   WHEN 'approval_request' THEN current_setting('openpc.test_approval_ttl_ms',true)::bigint END;
 IF current_setting('openpc.test_ttl_profile',true) IS DISTINCT FROM 'LOCAL_TEST'
   OR NEW.duration_policy_digest IS DISTINCT FROM current_setting('openpc.test_ttl_digest',true)
   OR NEW.duration_policy_digest !~ '^sha256:[0-9a-f]{64}$'
   OR lifetime_ms IS NULL OR lifetime_ms NOT BETWEEN 1 AND 2147483647
   OR NEW.expires_at<=NEW.created_at
   OR NEW.expires_at>NEW.created_at+lifetime_ms*interval '1 millisecond' THEN
  RAISE EXCEPTION 'PC-AUTH-0005-WORKFLOW-DURATION';
 END IF;
 RETURN NEW;
END $$;
ALTER FUNCTION openpc.guard_test_workflow_duration() OWNER TO openpc_control_owner;
REVOKE ALL ON FUNCTION openpc.guard_test_workflow_duration() FROM PUBLIC;
DROP TRIGGER IF EXISTS mutation_candidate_test_duration ON control.mutation_candidate;
CREATE TRIGGER mutation_candidate_test_duration BEFORE INSERT OR UPDATE ON control.mutation_candidate
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_test_workflow_duration();
DROP TRIGGER IF EXISTS approval_request_test_duration ON control.approval_request;
CREATE TRIGGER approval_request_test_duration BEFORE INSERT OR UPDATE ON control.approval_request
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_test_workflow_duration();
`;

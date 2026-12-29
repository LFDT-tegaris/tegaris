/** Exact import identity is retained independently of content addressing. */
export const runtimeWorkInputGuardsSql = `
CREATE OR REPLACE FUNCTION openpc.guard_runtime_work_input_binding()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.execution_started_at IS NOT NULL THEN
  IF OLD.runtime_configuration_input_id IS NOT NULL AND
   NEW.runtime_configuration_input_id IS DISTINCT FROM OLD.runtime_configuration_input_id
  THEN RAISE EXCEPTION 'PC-DATA-6004'; END IF;
  -- Legacy historical binding is explicit owner maintenance, never inference by
  -- an application worker. It cannot alter the original execution identity.
  IF OLD.runtime_configuration_input_id IS NULL AND NEW.runtime_configuration_input_id IS NOT NULL
   AND current_user<>'openpc_control_owner'
  THEN RAISE EXCEPTION 'PC-DATA-6004'; END IF;
 END IF;
 IF NEW.runtime_configuration_input_id IS NOT NULL AND
  (TG_OP='INSERT' OR NEW.runtime_configuration_input_id IS DISTINCT FROM OLD.runtime_configuration_input_id) THEN
  PERFORM 1 FROM control.runtime_configuration_input i
   WHERE i.runtime_configuration_input_id=NEW.runtime_configuration_input_id
    AND i.participant_id=NEW.participant_id AND i.privacy_domain_id=NEW.privacy_domain_id
    AND 'sha256:'||encode(i.configuration_digest,'hex')=NEW.configuration_digest;
  IF NOT FOUND THEN RAISE EXCEPTION 'PC-DATA-6004'; END IF;
 END IF;
 IF NEW.work_kind='RUNTIME_ACTIVATION' AND NEW.execution_started_at IS NOT NULL
  AND (TG_OP='INSERT' OR OLD.execution_started_at IS NULL) THEN
  IF NEW.runtime_configuration_input_id IS NULL OR NOT EXISTS(
   SELECT 1 FROM control.runtime_configuration_input_current_metadata i
    WHERE i.runtime_configuration_input_id=NEW.runtime_configuration_input_id
     AND i.participant_id=NEW.participant_id AND i.privacy_domain_id=NEW.privacy_domain_id
     AND 'sha256:'||encode(i.configuration_digest,'hex')=NEW.configuration_digest)
  THEN RAISE EXCEPTION 'PC-DATA-6007'; END IF;
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS runtime_work_input_binding ON control.configuration_work;
CREATE TRIGGER runtime_work_input_binding BEFORE INSERT OR UPDATE ON control.configuration_work
 FOR EACH ROW EXECUTE FUNCTION openpc.guard_runtime_work_input_binding();
`;

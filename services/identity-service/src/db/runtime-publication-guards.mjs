/** The source owner alone inserts signed profile evidence; retained evidence
 * cannot be changed by a later generic migration's default table grants. */
export const runtimePublicationGrantsSql = `
ALTER TABLE control.identity_runtime_snapshot_profile FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.identity_runtime_snapshot_profile FROM PUBLIC;
REVOKE UPDATE,DELETE ON control.identity_runtime_snapshot_profile FROM openpc_control_runtime,openpc_control_platform_runtime,openpc_control_reader,openpc_control_worker;
GRANT SELECT ON control.identity_runtime_snapshot_profile TO openpc_control_reader,openpc_control_worker,openpc_control_runtime,openpc_control_platform_runtime;
GRANT INSERT ON control.identity_runtime_snapshot_profile TO openpc_control_runtime,openpc_control_platform_runtime;
DROP TRIGGER IF EXISTS identity_runtime_snapshot_profile_immutable ON control.identity_runtime_snapshot_profile;
CREATE TRIGGER identity_runtime_snapshot_profile_immutable BEFORE UPDATE OR DELETE ON control.identity_runtime_snapshot_profile
 FOR EACH ROW EXECUTE FUNCTION openpc.reject_mutation();
`;

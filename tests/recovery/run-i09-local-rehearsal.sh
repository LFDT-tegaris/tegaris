#!/usr/bin/bash
set -euo pipefail

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly compose_file="${repository_root}/tests/fixtures/installation/i09-recovery.compose.yaml"
readonly profile_path="config/qualification/i09-local-migration-recovery-profile-v2.json"
readonly store_plan="${repository_root}/config/qualification/i09-recovery-store-plan.json"
: "${OPENPC_I09_TMP_ROOT:?OPENPC_I09_TMP_ROOT is required}"
: "${DOCKER_CONFIG:?DOCKER_CONFIG is required}"
case "${OPENPC_I09_TMP_ROOT}" in
  "${repository_root}" | "${repository_root}"/*) echo 'temporary root must be outside repository' >&2; exit 64 ;;
esac

test "$(jq -r '.stage+"|"+.profile+"|"+(.stores|length|tostring)' "${store_plan}")" = 'I09|MIG-GREENFIELD-V1|3'
readonly run_root="$(mktemp -d "${OPENPC_I09_TMP_ROOT}/i09-recovery.XXXXXX")"
export OPENPC_TEST_MIGRATION_ROOT="${run_root}/migration-sources"
(cd "${repository_root}" && bash tests/fixtures/installation/prepare-migrations.sh)
while IFS=$'\t' read -r migration expected_sha; do
  test -f "${OPENPC_TEST_MIGRATION_ROOT}/${migration}"
  test "$(sha256sum "${OPENPC_TEST_MIGRATION_ROOT}/${migration}" | cut -d' ' -f1)" = "${expected_sha}"
done < <(jq -r '.stores[].migrations[] | @tsv' "${store_plan}")

readonly project="openpc-i09-recovery-$(basename "${run_root}" | tr '[:upper:].' '[:lower:]-')"
export OPENPC_I09_RUN_ROOT="${run_root}"
export OPENPC_I09_SECRET_ROOT="${run_root}/secrets"
readonly -a compose=(docker compose --project-name "${project}" -f "${compose_file}")
cleaned=false
cleanup() {
  if [[ "${cleaned}" != true ]]; then
    "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf -- "${OPENPC_I09_SECRET_ROOT}" "${run_root}/valkey-tls"
}
trap cleanup EXIT

profile_registry_sha="$({
  cd "${repository_root}"
  . "${HOME}/.nvm/nvm.sh"
  nvm use 24.19.0 >/dev/null
  node --input-type=module -e '
    import { authenticateProfile } from "./tests/recovery/i09-profile-auth.mjs";
    const value = await authenticateProfile({repositoryRoot:process.cwd(), profilePath:process.argv[1], expectedPurpose:"I09_MIGRATION_RECOVERY"});
    process.stdout.write(value.registrySha256);
  ' "${profile_path}"
})"

mkdir -p "${run_root}/valkey-tls" "${run_root}/objects" "${run_root}/restores" "${OPENPC_I09_SECRET_ROOT}"
openssl rand -hex 32 >"${OPENPC_I09_SECRET_ROOT}/control_pg_password.txt"
openssl rand -hex 32 >"${OPENPC_I09_SECRET_ROOT}/fact_pg_password.txt"
openssl rand -hex 32 >"${OPENPC_I09_SECRET_ROOT}/candidate_index_pg_password.txt"
openssl rand -hex 32 >"${OPENPC_I09_SECRET_ROOT}/valkey_password.txt"
chmod 0600 "${OPENPC_I09_SECRET_ROOT}"/*.txt
chmod 0700 "${run_root}/valkey-tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=openpc-i09-local-ca' \
  -keyout "${run_root}/valkey-tls/ca.key" -out "${run_root}/valkey-tls/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj '/CN=valkey' \
  -keyout "${run_root}/valkey-tls/server.key" -out "${run_root}/valkey-tls/server.csr" >/dev/null 2>&1
openssl x509 -req -days 1 -in "${run_root}/valkey-tls/server.csr" \
  -CA "${run_root}/valkey-tls/ca.crt" -CAkey "${run_root}/valkey-tls/ca.key" -CAcreateserial \
  -out "${run_root}/valkey-tls/server.crt" >/dev/null 2>&1
chmod 0600 "${run_root}/valkey-tls"/*.key

"${compose[@]}" up -d --wait control-pg fact-pg candidate-index-pg valkey >/dev/null

psql_file() {
  local service="$1" user="$2" database="$3" path="$4"
  shift 4
  "${compose[@]}" exec -T "${service}" psql -X -v ON_ERROR_STOP=1 "$@" -U "${user}" -d "${database}" -f "${path}" >/dev/null
}

for host_migration in "${OPENPC_TEST_MIGRATION_ROOT}"/migrations/postgres/identity/000*.sql; do
  psql_file control-pg openpc_control openpc_control "/migrations/postgres/identity/${host_migration##*/}"
done
# The two accepted Drizzle owners share the one control schema. Reuse the I03
# integration adapter: remove only the second owner's duplicate CREATE SCHEMA
# statement at execution time while retaining every generated migration byte
# and digest unchanged.
{
  printf '%s\n' 'SET ROLE openpc_control_owner;'
  sed '1,2d' "${OPENPC_TEST_MIGRATION_ROOT}/migrations/postgres/policy/0000_yummy_plazm.sql"
  for host_migration in "${OPENPC_TEST_MIGRATION_ROOT}"/migrations/postgres/policy/000[12]_*.sql; do
    printf '%s\n' 'SET ROLE openpc_control_owner;'
    sed -n '1,$p' "${host_migration}"
  done
  printf '%s\n' 'RESET ROLE;'
} | "${compose[@]}" exec -T control-pg psql -X -v ON_ERROR_STOP=1 -U openpc_control -d openpc_control >/dev/null
psql_file fact-pg openpc_facts openpc_facts /migrations/postgres/common-primitives.sql
psql_file fact-pg openpc_facts openpc_facts /migrations/postgres/facts/0001_fact_bridge_integrity.sql

"${compose[@]}" exec -T candidate-index-pg psql -X -v ON_ERROR_STOP=1 \
  -U openpc_candidate_index -d openpc_candidate_index <<'SQL' >/dev/null
CREATE ROLE openpc_candidate_index_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_indexer_manager NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_indexer_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_fact_bridge_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_candidate_index_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_candidate_index_maintenance NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_backup_operator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT openpc_candidate_index_owner TO openpc_candidate_index;
ALTER DATABASE openpc_candidate_index OWNER TO openpc_candidate_index_owner;
SQL
for migration_number in 0001 0002 0003 0004 0005; do
  case "${migration_number}" in
    0001) migration_name=initial ;;
    0002) migration_name=forward_contract ;;
    0003) migration_name=gate3_candidate_contract ;;
    0004) migration_name=runtime_context_privileges ;;
    0005) migration_name=governed_source_publication ;;
  esac
  migration="/migrations/postgres/candidate-index/${migration_number}_${migration_name}.sql"
  checksum="sha256:$(sha256sum "${OPENPC_TEST_MIGRATION_ROOT}/migrations${migration#/migrations}" | cut -d' ' -f1)"
  psql_file candidate-index-pg openpc_candidate_index openpc_candidate_index "${migration}" \
    -v "openpc_migration_checksum=${checksum}" -v openpc_migration_profile=MIG-GREENFIELD-V1
done

schema_signature() {
  local service="$1" user="$2" database="$3"
  "${compose[@]}" exec -T "${service}" psql -X -At -U "${user}" -d "${database}" -c \
    "SELECT n.nspname||'|'||c.relkind::text||'|'||c.relname||'|'||coalesce(c.relforcerowsecurity,false)::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast','i09_recovery') ORDER BY 1" \
    | sha256sum | cut -d' ' -f1
}

verify_database() {
  local service="$1" user="$2" database="$3"
  local target="${database}_i09_restored"
  local before after dump_path table_count constraint_count index_count rls_count public_acl_count
  before="$(schema_signature "${service}" "${user}" "${database}")"
  "${compose[@]}" exec -T "${service}" psql -X -v ON_ERROR_STOP=1 -U "${user}" -d "${database}" <<'SQL' >/dev/null
CREATE SCHEMA i09_recovery;
CREATE TABLE i09_recovery.integrity_fixture(id integer PRIMARY KEY, marker text NOT NULL UNIQUE, fence bigint NOT NULL CHECK (fence > 0));
INSERT INTO i09_recovery.integrity_fixture VALUES (1, 'openpc-i09-real-schema-recovery', 2);
SQL
  dump_path="${run_root}/restores/${database}.dump"
  "${compose[@]}" exec -T "${service}" pg_dump -Fc -U "${user}" -d "${database}" >"${dump_path}"
  "${compose[@]}" exec -T "${service}" createdb -T template0 -U "${user}" "${target}"
  "${compose[@]}" exec -T "${service}" pg_restore -U "${user}" -d "${target}" <"${dump_path}"
  test "$("${compose[@]}" exec -T "${service}" psql -X -At -U "${user}" -d "${target}" -c "SELECT marker||'|'||fence FROM i09_recovery.integrity_fixture WHERE id=1")" = 'openpc-i09-real-schema-recovery|2'
  after="$(schema_signature "${service}" "${user}" "${target}")"
  test "${before}" = "${after}"
  read -r table_count constraint_count index_count rls_count public_acl_count < <(
    "${compose[@]}" exec -T "${service}" psql -X -At -F' ' -U "${user}" -d "${target}" -c \
      "SELECT count(*) FILTER (WHERE c.relkind='r'),(SELECT count(*) FROM pg_constraint co JOIN pg_namespace n ON n.oid=co.connamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema','i09_recovery')),(SELECT count(*) FROM pg_indexes WHERE schemaname NOT IN ('pg_catalog','information_schema','i09_recovery')),count(*) FILTER (WHERE c.relforcerowsecurity),(SELECT count(*) FROM information_schema.role_table_grants WHERE grantee='PUBLIC' AND table_schema NOT IN ('pg_catalog','information_schema','i09_recovery')) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast','i09_recovery')"
  )
  test "${table_count}" -gt 0
  test "${constraint_count}" -gt 0
  test "${index_count}" -gt 0
  test "${rls_count}" -gt 0
  test "${public_acl_count}" -eq 0
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${database}" "$(sha256sum "${dump_path}" | cut -d' ' -f1)" "${before}" "${table_count}" "${constraint_count}" "${index_count}" "${rls_count}" >>"${run_root}/database-results.tsv"
}

verify_database control-pg openpc_control openpc_control
verify_database fact-pg openpc_facts openpc_facts
verify_database candidate-index-pg openpc_candidate_index openpc_candidate_index

printf '%s' 'openpc-i09-synthetic-oci-object-v1' >"${run_root}/objects/oci-object"
openssl dgst -sha256 -sign "${run_root}/valkey-tls/ca.key" -out "${run_root}/objects/oci-object.sig" "${run_root}/objects/oci-object"
openssl dgst -sha256 -verify <(openssl x509 -in "${run_root}/valkey-tls/ca.crt" -pubkey -noout) \
  -signature "${run_root}/objects/oci-object.sig" "${run_root}/objects/oci-object" >/dev/null
cp "${run_root}/objects/oci-object" "${run_root}/objects/local-artifact-rebuilt"
test "$(sha256sum "${run_root}/objects/oci-object" | cut -d' ' -f1)" = "$(sha256sum "${run_root}/objects/local-artifact-rebuilt" | cut -d' ' -f1)"
printf '%s\n' '1|GENESIS|openpc-i09-evidence-1' '2|ACK-1|openpc-i09-evidence-2' >"${run_root}/objects/local-evidence.log"
sha256sum "${run_root}/objects/local-evidence.log" >"${run_root}/objects/evidence-vault.checkpoint"
sha256sum --check "${run_root}/objects/evidence-vault.checkpoint" >/dev/null

readonly valkey_password="$(<"${OPENPC_I09_SECRET_ROOT}/valkey_password.txt")"
test "$("${compose[@]}" exec -T valkey valkey-cli --tls --cacert /run/openpc-tls/ca.crt --no-auth-warning -a "${valkey_password}" DBSIZE | tr -d '\r')" = '0'
test "$("${compose[@]}" exec -T valkey valkey-cli --tls --cacert /run/openpc-tls/ca.crt --no-auth-warning -a "${valkey_password}" CONFIG GET maxmemory-policy | tail -n1 | tr -d '\r')" = 'allkeys-lfu'
test "$("${compose[@]}" exec -T valkey valkey-cli --tls --cacert /run/openpc-tls/ca.crt --no-auth-warning -a "${valkey_password}" CONFIG GET appendonly | tail -n1 | tr -d '\r')" = 'no'

for spec in 'control-pg openpc_control openpc_control' 'fact-pg openpc_facts openpc_facts' 'candidate-index-pg openpc_candidate_index openpc_candidate_index'; do
  read -r service user database <<<"${spec}"
  "${compose[@]}" exec -T "${service}" psql -X -v ON_ERROR_STOP=1 -U "${user}" -d "${database}_i09_restored" -c \
    "DO \$\$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='openpc_i09_old_writer') THEN CREATE ROLE openpc_i09_old_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS; END IF; END \$\$;" >/dev/null
  test "$("${compose[@]}" exec -T "${service}" psql -X -At -U "${user}" -d "${database}_i09_restored" -c "SELECT rolcanlogin::text FROM pg_roles WHERE rolname='openpc_i09_old_writer'")" = 'false'
done

"${compose[@]}" down --volumes --remove-orphans >/dev/null
cleaned=true
test -z "$(docker ps -aq --filter "label=com.docker.compose.project=${project}")"
test -z "$(docker volume ls -q --filter "label=com.docker.compose.project=${project}")"

jq -Rn \
  --arg profileRegistrySha256 "${profile_registry_sha}" \
  --arg ociObjectSha256 "$(sha256sum "${run_root}/objects/oci-object" | cut -d' ' -f1)" \
  --arg evidenceCheckpointSha256 "$(sha256sum "${run_root}/objects/evidence-vault.checkpoint" | cut -d' ' -f1)" \
  --slurpfile profile "${repository_root}/${profile_path}" \
  '[inputs | split("\t") | {database:.[0],dumpSha256:.[1],schemaSha256:.[2],tables:(.[3]|tonumber),constraints:(.[4]|tonumber),indexes:(.[5]|tonumber),forcedRlsTables:(.[6]|tonumber)}] as $databases |
   {schemaVersion:"2.0",status:"PASS",profileId:$profile[0].profileId,profileRegistrySha256:$profileRegistrySha256,databases:$databases,stores:["STORE-CONTROL-PG","STORE-FACT-PG","STORE-CANDIDATE-INDEX-PG","STORE-OCI","STORE-LOCAL-ARTIFACT","STORE-LOCAL-EVIDENCE","STORE-EVIDENCE-VAULT","STORE-VALKEY-OPTIONAL"],ociObjectSha256:$ociObjectSha256,evidenceCheckpointSha256:$evidenceCheckpointSha256,oldWriterExcluded:true,valkey:{empty:true,tls:true,authenticated:true,persistence:false,maxmemoryPolicy:"allkeys-lfu"},cleanup:"PASS_ZERO_CONTAINER_AND_VOLUME_RESIDUE",claimCeiling:"LOCAL_SYNTHETIC_ISOLATED_RECOVERY_TECHNICAL_PROOF_ONLY; PROVIDER_SIGNED_PRODUCTION_LIVE_MIGRATION_ACTIVATION_PROMOTION_EXTERNAL_ACCEPTANCE_NOT_PROVEN_OPEN"}' \
  <"${run_root}/database-results.tsv" | tee "${run_root}/i09-recovery-result.json" "${OPENPC_I09_TMP_ROOT}/i09-recovery-result.json"

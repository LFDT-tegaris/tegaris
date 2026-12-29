#!/usr/bin/bash
set -euo pipefail

source "$(git rev-parse --show-toplevel)/scripts/maintenance/integration-resources.sh"
# This historical proof intentionally allocates a cold isolated Rust target.
openpc_require_execution database
bash "$(git rev-parse --show-toplevel)/scripts/maintenance/run-bounded.sh" --profile database --peak-disk-gib 40 --reuse -- true
readonly MODE="${OPENPC_I06_GATE3_MODE:-full-proof}"
case "${MODE}" in
  predecessor-compatibility|full-proof) ;;
  *) printf 'UNSUPPORTED_MODE|%s\n' "${MODE}" >&2; exit 2 ;;
esac
if [[ "${MODE}" == "predecessor-compatibility" ]]; then
  readonly MIGRATION_PROFILE="MIG-PREDECESSOR-V1"
else
  readonly MIGRATION_PROFILE="MIG-GREENFIELD-V1"
fi
IFS= read -r -d '' REPOSITORY_ROOT < <(
  /usr/bin/realpath --zero "$(/usr/bin/dirname "${BASH_SOURCE[0]}")/../../.."
)
readonly REPOSITORY_ROOT
case "${REPOSITORY_ROOT}" in
  "$(git rev-parse --show-toplevel)") ;;
  *) printf 'REPOSITORY_ROOT_REJECTED|%s\n' "${REPOSITORY_ROOT}" >&2; exit 2 ;;
esac
readonly APPROVED_TEMP_ROOT="${REPOSITORY_ROOT%/*}/Agents/tmp"
readonly RUN_DIRECTORY="$(/usr/bin/mktemp -d "${APPROVED_TEMP_ROOT}/i06-gate3-postgres.XXXXXXXXXXXX")"
readonly RESOLVED_RUN_DIRECTORY="$(/usr/bin/realpath "${RUN_DIRECTORY}")"
case "${RESOLVED_RUN_DIRECTORY}" in
  "${APPROVED_TEMP_ROOT}"/i06-gate3-postgres.*) ;;
  *) printf 'RUN_DIRECTORY_REJECTED|%s\n' "${RESOLVED_RUN_DIRECTORY}" >&2; exit 2 ;;
esac
if [[ "$(/usr/bin/stat -c '%u' "${RESOLVED_RUN_DIRECTORY}")" != "$(/usr/bin/id -u)" ]]; then
  printf 'RUN_DIRECTORY_OWNERSHIP_REJECTED|%s\n' "${RESOLVED_RUN_DIRECTORY}" >&2
  exit 2
fi
readonly CARGO_TARGET_DIR="${RESOLVED_RUN_DIRECTORY}/cargo-target"
readonly RESOLVED_CARGO_TARGET_DIR="$(/usr/bin/realpath --canonicalize-missing "${CARGO_TARGET_DIR}")"
if [[ "${RESOLVED_CARGO_TARGET_DIR}" != "${RESOLVED_RUN_DIRECTORY}/cargo-target" ]]; then
  printf 'CARGO_TARGET_DIRECTORY_REJECTED|%s\n' "${RESOLVED_CARGO_TARGET_DIR}" >&2
  exit 2
fi
export CARGO_TARGET_DIR
readonly RUST_PROOF_LOG="${RESOLVED_RUN_DIRECTORY}/rust-store-proof.log"
readonly STORE_INTERNAL_PROOF_LOG="${RESOLVED_RUN_DIRECTORY}/store-internal-proof.log"
readonly SQL_PROOF_LOG="${RESOLVED_RUN_DIRECTORY}/sql-database-proof.log"
readonly EXPECTED_ALL_IDS="${RESOLVED_RUN_DIRECTORY}/expected-all-assertion-ids.txt"
readonly EXPECTED_SQL_IDS="${RESOLVED_RUN_DIRECTORY}/expected-sql-assertion-ids.txt"
readonly EXPECTED_RUST_IDS="${RESOLVED_RUN_DIRECTORY}/expected-rust-assertion-ids.txt"
readonly ACTUAL_RUST_IDS="${RESOLVED_RUN_DIRECTORY}/actual-rust-assertion-ids.txt"
readonly ACTUAL_SQL_IDS="${RESOLVED_RUN_DIRECTORY}/actual-sql-assertion-ids.txt"
readonly ACTUAL_MERGED_IDS="${RESOLVED_RUN_DIRECTORY}/actual-merged-assertion-ids.txt"
readonly -a OWNED_RUN_FILES=(
  "${RUST_PROOF_LOG}"
  "${STORE_INTERNAL_PROOF_LOG}"
  "${SQL_PROOF_LOG}"
  "${EXPECTED_ALL_IDS}"
  "${EXPECTED_SQL_IDS}"
  "${EXPECTED_RUST_IDS}"
  "${ACTUAL_RUST_IDS}"
  "${ACTUAL_SQL_IDS}"
  "${ACTUAL_MERGED_IDS}"
)
readonly RUN_ID="${RESOLVED_RUN_DIRECTORY##*.}"
if [[ ! "${RUN_ID}" =~ ^[A-Za-z0-9]{12}$ ]]; then
  printf 'RUN_ID_REJECTED|%s\n' "${RUN_ID}" >&2
  exit 2
fi
readonly OWNERSHIP_LABEL="openpc.i06.gate3.run-id=${RUN_ID}"
readonly CONTAINER_NAME="openpc-i06-gate3-${MODE}-${RUN_ID}"
readonly NETWORK_NAME="openpc-i06-gate3-${MODE}-network-${RUN_ID}"
readonly VOLUME_NAME="openpc-i06-gate3-${MODE}-volume-${RUN_ID}"
readonly POSTGRES_PASSWORD="openpc_i06_gate3_local_only"
readonly POSTGRES_IMAGE="docker.io/library/postgres:18.6@sha256:7341002d2b8c7c5bdd7542a671a95b36196c0b5b888daf454ae4fc33ba5346d7"
CONTAINER_CREATED=false
NETWORK_CREATED=false
VOLUME_CREATED=false

if docker container inspect "${CONTAINER_NAME}" >/dev/null 2>&1 \
  || docker network inspect "${NETWORK_NAME}" >/dev/null 2>&1 \
  || docker volume inspect "${VOLUME_NAME}" >/dev/null 2>&1; then
  printf 'OWNED_RESOURCE_NAME_COLLISION|%s\n' "${RUN_ID}" >&2
  exit 2
fi

cleanup() {
  local WORKLOAD_STATUS=$?
  trap - EXIT
  local CLEANUP_STATUS=0
  local LABEL=""
  local TARGET_PATH=""
  local RUN_FILE=""
  local RUN_FILE_PARENT=""
  if [[ "${CONTAINER_CREATED}" == true && "${CONTAINER_NAME}" == "openpc-i06-gate3-${MODE}-${RUN_ID}" ]]; then
    LABEL="$(docker container inspect --format '{{ index .Config.Labels "openpc.i06.gate3.run-id" }}' "${CONTAINER_NAME}" 2>/dev/null || true)"
    if [[ "${LABEL}" == "${RUN_ID}" ]]; then
      docker container rm --force "${CONTAINER_NAME}" >/dev/null || CLEANUP_STATUS=1
    else
      CLEANUP_STATUS=1
    fi
  fi
  if [[ "${VOLUME_CREATED}" == true && "${VOLUME_NAME}" == "openpc-i06-gate3-${MODE}-volume-${RUN_ID}" ]]; then
    LABEL="$(docker volume inspect --format '{{ index .Labels "openpc.i06.gate3.run-id" }}' "${VOLUME_NAME}" 2>/dev/null || true)"
    if [[ "${LABEL}" == "${RUN_ID}" ]]; then
      docker volume rm "${VOLUME_NAME}" >/dev/null || CLEANUP_STATUS=1
    else
      CLEANUP_STATUS=1
    fi
  fi
  if [[ "${NETWORK_CREATED}" == true && "${NETWORK_NAME}" == "openpc-i06-gate3-${MODE}-network-${RUN_ID}" ]]; then
    LABEL="$(docker network inspect --format '{{ index .Labels "openpc.i06.gate3.run-id" }}' "${NETWORK_NAME}" 2>/dev/null || true)"
    if [[ "${LABEL}" == "${RUN_ID}" ]]; then
      docker network rm "${NETWORK_NAME}" >/dev/null || CLEANUP_STATUS=1
    else
      CLEANUP_STATUS=1
    fi
  fi
  if [[ -e "${CARGO_TARGET_DIR}" ]]; then
    TARGET_PATH="$(/usr/bin/realpath "${CARGO_TARGET_DIR}" 2>/dev/null || true)"
    if [[ "${TARGET_PATH}" == "${RESOLVED_RUN_DIRECTORY}/cargo-target" \
      && -d "${CARGO_TARGET_DIR}" && ! -L "${CARGO_TARGET_DIR}" \
      && "$(/usr/bin/stat -c '%u' "${CARGO_TARGET_DIR}")" == "$(/usr/bin/id -u)" ]]; then
      /usr/bin/rm --recursive --force --one-file-system -- "${CARGO_TARGET_DIR}" || CLEANUP_STATUS=1
    else
      CLEANUP_STATUS=1
    fi
  fi
  if [[ "${CONTAINER_CREATED}" == true ]] && docker container inspect "${CONTAINER_NAME}" >/dev/null 2>&1; then CLEANUP_STATUS=1; fi
  if [[ "${VOLUME_CREATED}" == true ]] && docker volume inspect "${VOLUME_NAME}" >/dev/null 2>&1; then CLEANUP_STATUS=1; fi
  if [[ "${NETWORK_CREATED}" == true ]] && docker network inspect "${NETWORK_NAME}" >/dev/null 2>&1; then CLEANUP_STATUS=1; fi
  if [[ -e "${CARGO_TARGET_DIR}" ]]; then CLEANUP_STATUS=1; fi
  for RUN_FILE in "${OWNED_RUN_FILES[@]}"; do
    if [[ -e "${RUN_FILE}" || -L "${RUN_FILE}" ]]; then
      RUN_FILE_PARENT="$(/usr/bin/realpath --canonicalize-missing "$(/usr/bin/dirname "${RUN_FILE}")" 2>/dev/null || true)"
      if [[ "${RUN_FILE_PARENT}" == "${RESOLVED_RUN_DIRECTORY}" \
        && -f "${RUN_FILE}" && ! -L "${RUN_FILE}" \
        && "$(/usr/bin/stat -c '%u' "${RUN_FILE}")" == "$(/usr/bin/id -u)" ]]; then
        /usr/bin/rm -- "${RUN_FILE}" || CLEANUP_STATUS=1
      else
        CLEANUP_STATUS=1
      fi
    fi
  done
  if [[ -d "${RESOLVED_RUN_DIRECTORY}" && ! -L "${RESOLVED_RUN_DIRECTORY}" \
    && "$(/usr/bin/stat -c '%u' "${RESOLVED_RUN_DIRECTORY}")" == "$(/usr/bin/id -u)" ]]; then
    if [[ -z "$(/usr/bin/find "${RESOLVED_RUN_DIRECTORY}" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
      /usr/bin/rmdir -- "${RESOLVED_RUN_DIRECTORY}" || CLEANUP_STATUS=1
    else
      CLEANUP_STATUS=1
    fi
  else
    CLEANUP_STATUS=1
  fi
  if [[ -e "${RESOLVED_RUN_DIRECTORY}" || -L "${RESOLVED_RUN_DIRECTORY}" ]]; then CLEANUP_STATUS=1; fi
  if [[ "${CLEANUP_STATUS}" -eq 0 ]]; then
    printf 'OWNED_RESOURCE_CLEANUP|PASS\n'
    exit "${WORKLOAD_STATUS}"
  fi
  printf 'OWNED_RESOURCE_CLEANUP|FAIL\n' >&2
  if [[ "${WORKLOAD_STATUS}" -eq 0 ]]; then
    exit 1
  fi
  exit "${WORKLOAD_STATUS}"
}
trap cleanup EXIT

/usr/bin/mkdir --mode=0700 "${CARGO_TARGET_DIR}"
if [[ "$(/usr/bin/stat -c '%u' "${CARGO_TARGET_DIR}")" != "$(/usr/bin/id -u)" ]]; then
  printf 'CARGO_TARGET_DIRECTORY_OWNERSHIP_REJECTED|%s\n' "${CARGO_TARGET_DIR}" >&2
  exit 2
fi

docker network create --label "${OWNERSHIP_LABEL}" "${NETWORK_NAME}" >/dev/null
NETWORK_CREATED=true
docker volume create --label "${OWNERSHIP_LABEL}" "${VOLUME_NAME}" >/dev/null
VOLUME_CREATED=true
docker container create --name "${CONTAINER_NAME}" \
  --label "${OWNERSHIP_LABEL}" \
  --network "${NETWORK_NAME}" \
  --publish 127.0.0.1::5432 \
  --mount "type=volume,source=${VOLUME_NAME},target=/var/lib/postgresql" \
  --mount "type=bind,source=${REPOSITORY_ROOT},target=/workspace,readonly" \
  --env "POSTGRES_PASSWORD=${POSTGRES_PASSWORD}" \
  "${POSTGRES_IMAGE}" >/dev/null
CONTAINER_CREATED=true
docker container start "${CONTAINER_NAME}" >/dev/null

readonly POSTGRES_INIT_COMPLETE_MARKER="PostgreSQL init process complete; ready for start up."
for ATTEMPT in {1..60}; do
  POSTGRES_LOGS="$(docker logs "${CONTAINER_NAME}" 2>&1 || true)"
  if [[ "${POSTGRES_LOGS}" == *"${POSTGRES_INIT_COMPLETE_MARKER}"* ]] \
    && docker exec "${CONTAINER_NAME}" pg_isready -U postgres -d postgres >/dev/null 2>&1; then
    break
  fi
  if [[ "${ATTEMPT}" -eq 60 ]]; then
    exit 1
  fi
  sleep 1
done

readonly -a ADMIN_PSQL=(docker exec -i -e "PGPASSWORD=${POSTGRES_PASSWORD}" "${CONTAINER_NAME}" psql -X -v ON_ERROR_STOP=1 -q -U postgres)
"${ADMIN_PSQL[@]}" -d postgres <<SQL
CREATE ROLE openpc_candidate_index_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_indexer_manager NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_indexer_writer LOGIN PASSWORD '${POSTGRES_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_fact_bridge_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_candidate_index_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_candidate_index_maintenance NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE openpc_backup_operator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE openpc_candidate_index OWNER openpc_candidate_index_owner;
SQL

"${ADMIN_PSQL[@]}" -d postgres \
  -v openpc_migration_checksum=sha256:f25f3f390ab9519dac0b502ecb363dfc4176700ded103a3a0b32a6706b833f8f \
  -v "openpc_migration_profile=${MIGRATION_PROFILE}" \
  -f /workspace/migrations/postgres/candidate-index/0001_initial.sql >/dev/null
"${ADMIN_PSQL[@]}" -d postgres \
  -v openpc_migration_checksum=sha256:42c7cd943ea8b02ea10a003fe223b5eb78e55ffc7a99d7db20e51196de52f005 \
  -v "openpc_migration_profile=${MIGRATION_PROFILE}" \
  -f /workspace/migrations/postgres/candidate-index/0002_forward_contract.sql >/dev/null

readonly MIGRATION_0003_SHA="$(
  /usr/bin/sha256sum "${REPOSITORY_ROOT}/migrations/postgres/candidate-index/0003_gate3_candidate_contract.sql" \
    | /usr/bin/cut -d' ' -f1
)"
readonly MIGRATION_0004_SHA="$(sha256sum "${REPOSITORY_ROOT}/migrations/postgres/candidate-index/0004_runtime_context_privileges.sql" | cut -d' ' -f1)"
readonly MIGRATION_0005_SHA="$(sha256sum "${REPOSITORY_ROOT}/migrations/postgres/candidate-index/0005_governed_source_publication.sql" | cut -d' ' -f1)"
readonly MIGRATION_0006_SHA="$(sha256sum "${REPOSITORY_ROOT}/migrations/postgres/candidate-index/0006_fact_bridge_admission_envelope.sql" | cut -d' ' -f1)"
readonly MIGRATION_0007_SHA="$(sha256sum "${REPOSITORY_ROOT}/migrations/postgres/candidate-index/0007_source_fence_occurrences.sql" | cut -d' ' -f1)"

if [[ "${MODE}" == "predecessor-compatibility" ]]; then
  "${ADMIN_PSQL[@]}" -d openpc_candidate_index \
    -f /workspace/tests/fixtures/indexers/candidate_projection.sql >/dev/null
  "${ADMIN_PSQL[@]}" -d postgres \
    -v "openpc_migration_checksum=sha256:${MIGRATION_0003_SHA}" \
    -v openpc_migration_profile=MIG-PREDECESSOR-V1 \
    -f /workspace/migrations/postgres/candidate-index/0003_gate3_candidate_contract.sql >/dev/null
  "${ADMIN_PSQL[@]}" -d openpc_candidate_index \
    -v "openpc_migration_checksum=sha256:${MIGRATION_0004_SHA}" \
    -v "openpc_migration_0005_checksum=sha256:${MIGRATION_0005_SHA}" \
    -v "openpc_migration_0006_checksum=sha256:${MIGRATION_0006_SHA}" \
    -v "openpc_migration_0007_checksum=sha256:${MIGRATION_0007_SHA}" \
    -v openpc_migration_profile=MIG-PREDECESSOR-V1 <<'SQL'
\ir /workspace/migrations/postgres/candidate-index/0004_runtime_context_privileges.sql
\set openpc_migration_checksum :openpc_migration_0005_checksum
\ir /workspace/migrations/postgres/candidate-index/0005_governed_source_publication.sql
\set openpc_migration_checksum :openpc_migration_0006_checksum
\ir /workspace/migrations/postgres/candidate-index/0006_fact_bridge_admission_envelope.sql
\set openpc_migration_checksum :openpc_migration_0007_checksum
\ir /workspace/migrations/postgres/candidate-index/0007_source_fence_occurrences.sql

BEGIN;
SET ROLE openpc_indexer_writer;
SELECT openpc.set_request_context(
  'PARTICIPANT',
  '018f47a5-4a58-7b21-8f3a-111111111111',
  '018f47a5-4a58-7b21-8f3a-222222222222',
  '018f47a5-4a58-7b21-8f3a-dddddddddddd',
  'ACT-CANDIDATE_WRITE-V1', false
);
SELECT openpc.assert_request_context(true);
RESET ROLE;
SET ROLE openpc_candidate_index_owner;

DO $legacy$
DECLARE
  rejected boolean;
  constraint_name text;
BEGIN
  IF (SELECT count(*) FROM candidate.projection_profile
       WHERE projection_profile_id='018f47a5-4a58-7b21-8f3a-444444444444'
         AND data_class IS NULL) <> 1 THEN
    RAISE EXCEPTION 'PREDECESSOR_PROJECTION_PROFILE_NOT_PRESERVED';
  END IF;
  IF (SELECT count(*) FROM candidate.candidate_block
       WHERE candidate_block_id='018f47a5-4a58-7b21-8f3a-aaaaaaaaaaaa'
         AND candidate_partition_id IS NULL AND finality_kind IS NULL
         AND finality_evidence_digest IS NULL AND finality_head_number IS NULL
         AND finality_head_hash IS NULL) <> 1 THEN
    RAISE EXCEPTION 'PREDECESSOR_CANDIDATE_BLOCK_NOT_PRESERVED';
  END IF;
  IF (SELECT count(*) FROM candidate.candidate_event
       WHERE candidate_event_id='018f47a5-4a58-7b21-8f3a-bbbbbbbbbbbb'
         AND candidate_partition_id IS NULL AND record_kind IS NULL
         AND record_sequence IS NULL AND record_id IS NULL AND schema_digest IS NULL
         AND normalized_digest IS NULL AND evidence_digest IS NULL
         AND target_address IS NULL AND call_parameter_digest IS NULL) <> 1 THEN
    RAISE EXCEPTION 'PREDECESSOR_CANDIDATE_EVENT_NOT_PRESERVED';
  END IF;
  IF (SELECT count(*) FROM candidate.checkpoint
       WHERE checkpoint_id='018f47a5-4a58-7b21-8f3a-cccccccccccc'
         AND candidate_partition_id IS NULL AND batch_id IS NULL
         AND batch_sequence IS NULL AND batch_digest IS NULL
         AND predecessor_batch_digest IS NULL AND range_start IS NULL
         AND range_end IS NULL AND authoritative_empty IS NULL) <> 1 THEN
    RAISE EXCEPTION 'PREDECESSOR_CHECKPOINT_NOT_PRESERVED';
  END IF;

  FOREACH constraint_name IN ARRAY ARRAY[
    'projection_profile_data_class_required',
    'projection_profile_identity_closed',
    'candidate_block_gate3_fields_required',
    'candidate_block_partition_fk',
    'candidate_block_finality_closed',
    'candidate_event_gate3_fields_required',
    'candidate_event_partition_fk',
    'candidate_event_record_identity_closed',
    'candidate_event_content_bound',
    'checkpoint_gate3_fields_required',
    'checkpoint_gate3_values_closed',
    'checkpoint_partition_fk'
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint
       WHERE conname=constraint_name AND NOT convalidated
         AND conrelid IN (
           'candidate.projection_profile'::regclass,
           'candidate.candidate_block'::regclass,
           'candidate.candidate_event'::regclass,
           'candidate.checkpoint'::regclass
         )
    ) THEN
      RAISE EXCEPTION 'PREDECESSOR_NOT_VALID_CONSTRAINT_MISSING: %', constraint_name;
    END IF;
  END LOOP;

  rejected := false;
  BEGIN
    UPDATE candidate.projection_profile SET row_version=row_version
     WHERE projection_profile_id='018f47a5-4a58-7b21-8f3a-444444444444';
  EXCEPTION WHEN OTHERS THEN rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'INCOMPLETE_PROJECTION_PROFILE_UPDATE_ACCEPTED'; END IF;

  rejected := false;
  BEGIN
    INSERT INTO candidate.candidate_block(
      candidate_block_id,participant_id,privacy_domain_id,projection_generation_id,
      chain_namespace,block_hash,parent_hash,block_number,block_timestamp,
      finality_state,observed_at,source_payload_digest
    ) VALUES (
      '018f47a5-4a58-7b21-8f3a-d0d0d0d0d0d0',
      '018f47a5-4a58-7b21-8f3a-111111111111','018f47a5-4a58-7b21-8f3a-222222222222',
      '018f47a5-4a58-7b21-8f3a-555555555555','eip155:1',decode(repeat('80',32),'hex'),
      decode(repeat('7f',32),'hex'),11,clock_timestamp(),'FINALIZED',clock_timestamp(),decode(repeat('81',32),'hex')
    );
  EXCEPTION WHEN OTHERS THEN rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'INCOMPLETE_CANDIDATE_BLOCK_INSERT_ACCEPTED'; END IF;

  rejected := false;
  BEGIN
    INSERT INTO candidate.candidate_event(
      candidate_event_id,participant_id,privacy_domain_id,projection_generation_id,candidate_block_id,
      transaction_hash,transaction_index,log_index,contract_address,event_signature,
      candidate_key_digest,payload_cbor,payload_digest,state,observed_at
    ) VALUES (
      '018f47a5-4a58-7b21-8f3a-e0e0e0e0e0e0',
      '018f47a5-4a58-7b21-8f3a-111111111111','018f47a5-4a58-7b21-8f3a-222222222222',
      '018f47a5-4a58-7b21-8f3a-555555555555','018f47a5-4a58-7b21-8f3a-aaaaaaaaaaaa',
      decode(repeat('82',32),'hex'),0,1,decode(repeat('22',20),'hex'),decode(repeat('83',32),'hex'),
      decode(repeat('84',32),'hex'),decode('a1','hex'),sha256(decode('a1','hex')),'OBSERVED',clock_timestamp()
    );
  EXCEPTION WHEN OTHERS THEN rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'INCOMPLETE_CANDIDATE_EVENT_INSERT_ACCEPTED'; END IF;

  rejected := false;
  BEGIN
    INSERT INTO candidate.checkpoint(
      checkpoint_id,participant_id,privacy_domain_id,projection_generation_id,
      checkpoint_kind,position_cbor,position_digest,state,observed_at,completed_at
    ) VALUES (
      '018f47a5-4a58-7b21-8f3a-f0f0f0f0f0f0',
      '018f47a5-4a58-7b21-8f3a-111111111111','018f47a5-4a58-7b21-8f3a-222222222222',
      '018f47a5-4a58-7b21-8f3a-555555555555','BLOCK',decode('a1','hex'),sha256(decode('a1','hex')),
      'COMPLETE',clock_timestamp(),clock_timestamp()
    );
  EXCEPTION WHEN OTHERS THEN rejected := true;
  END;
  IF NOT rejected THEN RAISE EXCEPTION 'INCOMPLETE_CHECKPOINT_INSERT_ACCEPTED'; END IF;
END
$legacy$;

RESET ROLE;
SET ROLE openpc_candidate_index_owner;
INSERT INTO candidate.candidate_partition(
  candidate_partition_id,participant_id,privacy_domain_id,projection_generation_id,source_profile_id,
  plan_digest,source_id,partition_id,range_start,range_end,range_end_open,binding_cbor,binding_digest
) VALUES (
  '018f47a5-4a58-7b21-8f3a-c0c0c0c0c0c0',
  '018f47a5-4a58-7b21-8f3a-111111111111','018f47a5-4a58-7b21-8f3a-222222222222',
  '018f47a5-4a58-7b21-8f3a-555555555555','018f47a5-4a58-7b21-8f3a-333333333333',
  sha256(decode('a0','hex')),'source','partition',1,30,false,decode('a0','hex'),sha256(decode('a0','hex'))
);
RESET ROLE;
SET ROLE openpc_indexer_writer;
SELECT '018f47a5-4a58-7b21-8f3a-c0c0c0c0c0c0'::uuid AS candidate_partition_id \gset

INSERT INTO candidate.candidate_block(
  candidate_block_id,participant_id,privacy_domain_id,projection_generation_id,candidate_partition_id,
  chain_namespace,block_hash,parent_hash,block_number,block_timestamp,finality_state,observed_at,
  source_payload_digest,finality_kind,finality_evidence_digest,finality_head_number,finality_head_hash
) VALUES (
  '018f47a5-4a58-7b21-8f3a-dddddddddddd',
  '018f47a5-4a58-7b21-8f3a-111111111111','018f47a5-4a58-7b21-8f3a-222222222222',
  '018f47a5-4a58-7b21-8f3a-555555555555',:'candidate_partition_id','eip155:1',
  decode(repeat('85',32),'hex'),decode(repeat('84',32),'hex'),20,clock_timestamp(),'FINALIZED',
  clock_timestamp(),decode(repeat('86',32),'hex'),'CONFIRMATIONS',decode(repeat('87',32),'hex'),31,
  decode(repeat('88',32),'hex')
);
INSERT INTO candidate.candidate_event(
  candidate_event_id,participant_id,privacy_domain_id,projection_generation_id,candidate_partition_id,
  candidate_block_id,record_kind,record_sequence,record_id,schema_digest,normalized_digest,evidence_digest,
  transaction_hash,transaction_index,log_index,contract_address,event_signature,
  candidate_key_digest,payload_cbor,payload_digest,state,observed_at
) VALUES (
  '018f47a5-4a58-7b21-8f3a-eeeeeeeeeeee',
  '018f47a5-4a58-7b21-8f3a-111111111111','018f47a5-4a58-7b21-8f3a-222222222222',
  '018f47a5-4a58-7b21-8f3a-555555555555',:'candidate_partition_id',
  '018f47a5-4a58-7b21-8f3a-dddddddddddd','EVENT_LOG',1,'gate3-record',
  decode(repeat('89',32),'hex'),sha256(decode('a1','hex')),decode(repeat('8a',32),'hex'),
  decode(repeat('8b',32),'hex'),0,0,decode(repeat('22',20),'hex'),decode(repeat('8c',32),'hex'),
  decode(repeat('8d',32),'hex'),decode('a1','hex'),sha256(decode('a1','hex')),'OBSERVED',clock_timestamp()
);
INSERT INTO candidate.checkpoint(
  checkpoint_id,participant_id,privacy_domain_id,projection_generation_id,candidate_partition_id,
  checkpoint_kind,position_cbor,position_digest,state,batch_id,batch_sequence,batch_digest,
  predecessor_batch_digest,range_start,range_end,authoritative_empty,observed_at,completed_at
) VALUES (
  '018f47a5-4a58-7b21-8f3a-ffffffffffff',
  '018f47a5-4a58-7b21-8f3a-111111111111','018f47a5-4a58-7b21-8f3a-222222222222',
  '018f47a5-4a58-7b21-8f3a-555555555555',:'candidate_partition_id','BLOCK',
  decode('a1','hex'),sha256(decode('a1','hex')),'COMPLETE','gate3-batch',1,
  decode(repeat('8e',32),'hex'),NULL,20,20,false,clock_timestamp(),clock_timestamp()
);

DO $gate3$
DECLARE candidate_partition_uuid uuid;
BEGIN
  SELECT candidate_partition_id INTO STRICT candidate_partition_uuid
    FROM candidate.candidate_partition
   WHERE participant_id='018f47a5-4a58-7b21-8f3a-111111111111'
     AND privacy_domain_id='018f47a5-4a58-7b21-8f3a-222222222222'
     AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555'
     AND source_profile_id='018f47a5-4a58-7b21-8f3a-333333333333'
     AND source_id='source' AND partition_id='partition';
  IF candidate_partition_uuid::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'PARTITION_ID_NOT_DATABASE_UUIDV7';
  END IF;
  IF (SELECT count(*) FROM candidate.candidate_partition
       WHERE candidate_partition_id=candidate_partition_uuid AND authority_eligible=false
         AND participant_id='018f47a5-4a58-7b21-8f3a-111111111111'
         AND privacy_domain_id='018f47a5-4a58-7b21-8f3a-222222222222'
         AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555'
         AND source_profile_id='018f47a5-4a58-7b21-8f3a-333333333333'
         AND source_id='source' AND partition_id='partition' AND range_start=1 AND range_end=30
         AND NOT range_end_open AND sha256(binding_cbor)=binding_digest) <> 1 THEN
    RAISE EXCEPTION 'FULL_CANDIDATE_PARTITION_NOT_PERSISTED';
  END IF;
  IF (SELECT count(*) FROM candidate.candidate_block
       WHERE candidate_block_id='018f47a5-4a58-7b21-8f3a-dddddddddddd'
         AND candidate_partition_id=candidate_partition_uuid) <> 1
     OR (SELECT count(*) FROM candidate.candidate_event
       WHERE candidate_event_id='018f47a5-4a58-7b21-8f3a-eeeeeeeeeeee'
         AND candidate_partition_id=candidate_partition_uuid) <> 1
     OR (SELECT count(*) FROM candidate.checkpoint
       WHERE checkpoint_id='018f47a5-4a58-7b21-8f3a-ffffffffffff'
         AND candidate_partition_id=candidate_partition_uuid) <> 1 THEN
    RAISE EXCEPTION 'FULL_GATE3_PARTITION_FOREIGN_KEYS_NOT_PERSISTED';
  END IF;
END
$gate3$;

RESET ROLE;
DO $catalog$
DECLARE
  emitter_function_oid regprocedure := 'candidate.emit_outbox_event(openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,openpc.event_type,candidate.schema_reference,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes)'::regprocedure;
BEGIN
  IF (SELECT count(*) FROM candidate.schema_migration
       WHERE migration_id='OPENPC-MIG-CANDIDATE-0003'
         AND profile='MIG-PREDECESSOR-V1' AND phase='M3_SHADOW_DIFFERENTIAL_PROOF') <> 1 THEN
    RAISE EXCEPTION 'PREDECESSOR_SCHEMA_MIGRATION_ATTESTATION_MISSING';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_class WHERE oid='candidate.candidate_partition'::regclass AND relrowsecurity AND relforcerowsecurity)
     OR NOT EXISTS (SELECT 1 FROM pg_class WHERE oid='candidate.candidate_invalidation'::regclass AND relrowsecurity AND relforcerowsecurity) THEN
    RAISE EXCEPTION 'GATE3_RLS_NOT_FORCED';
  END IF;
  IF 'https://schemas.openpc.local/event-payloads.schema.json'::candidate.schema_reference::text
       <> 'https://schemas.openpc.local/event-payloads.schema.json' THEN
    RAISE EXCEPTION 'PREDECESSOR_SCHEMA_DOCUMENT_URI_INCOMPATIBLE';
  END IF;
  IF NOT has_function_privilege('openpc_indexer_writer',emitter_function_oid,'EXECUTE')
     OR EXISTS (
       SELECT 1
         FROM pg_proc p,
              LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) acl
        WHERE p.oid=emitter_function_oid
          AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
     )
     OR has_table_privilege('openpc_indexer_writer','candidate.candidate_partition','INSERT')
     OR has_table_privilege('openpc_indexer_writer','candidate.candidate_partition','UPDATE')
     OR has_table_privilege('openpc_indexer_writer','candidate.candidate_partition','DELETE')
     OR has_table_privilege('openpc_indexer_writer','candidate.source_profile','INSERT')
     OR has_table_privilege('openpc_indexer_writer','candidate.source_profile','UPDATE')
     OR has_table_privilege('openpc_indexer_writer','candidate.source_profile','DELETE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_profile','INSERT')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_profile','UPDATE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_profile','DELETE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_generation','INSERT')
     OR NOT has_table_privilege('openpc_indexer_writer','candidate.projection_generation','UPDATE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_generation','DELETE') THEN
    RAISE EXCEPTION 'PARTITION_FUNCTION_OR_DML_GRANT_INVALID';
  END IF;
  IF to_regprocedure('candidate.register_partition(openpc.uuid_v7,openpc.uuid_v7,openpc.uuid_v7,openpc.uuid_v7,openpc.sha256_bytes,text,text,openpc.uint64,openpc.uint64,boolean,openpc.cbor_payload,openpc.sha256_bytes)') IS NOT NULL
     OR to_regprocedure('candidate.lock_partition(openpc.uuid_v7,openpc.uuid_v7,openpc.uuid_v7,text,text)') IS NOT NULL
     OR EXISTS (
       SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog','information_schema')
     ) THEN
    RAISE EXCEPTION 'SECURITY_DEFINER_OR_RUNTIME_PARTITION_FUNCTION_PRESENT';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner
     WHERE p.oid=emitter_function_oid AND NOT p.prosecdef
       AND p.proconfig = ARRAY['search_path=pg_catalog, candidate, openpc']
       AND r.rolname='openpc_candidate_index_owner'
  ) OR (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
         WHERE n.nspname='candidate' AND p.proname='emit_outbox_event') <> 1 THEN
    RAISE EXCEPTION 'OUTBOX_EMITTER_OWNERSHIP_INVALID';
  END IF;
END
$catalog$;
COMMIT;
SQL
  printf 'PREDECESSOR_COMPATIBILITY|PASS\n'
  printf 'MIGRATION_0003_SHA256|%s\n' "${MIGRATION_0003_SHA}"
  printf 'FIXTURE_SHA256|%s\n' "$(/usr/bin/sha256sum "${REPOSITORY_ROOT}/tests/fixtures/indexers/candidate_projection.sql" | /usr/bin/cut -d' ' -f1)"
  exit 0
fi

"${ADMIN_PSQL[@]}" -d postgres \
  -v "openpc_migration_checksum=sha256:${MIGRATION_0003_SHA}" \
  -v openpc_migration_profile=MIG-GREENFIELD-V1 \
  -f /workspace/migrations/postgres/candidate-index/0003_gate3_candidate_contract.sql >/dev/null
"${ADMIN_PSQL[@]}" -d openpc_candidate_index \
  -v "openpc_migration_checksum=sha256:${MIGRATION_0004_SHA}" \
    -v "openpc_migration_0005_checksum=sha256:${MIGRATION_0005_SHA}" \
    -v "openpc_migration_0006_checksum=sha256:${MIGRATION_0006_SHA}" \
    -v "openpc_migration_0007_checksum=sha256:${MIGRATION_0007_SHA}" \
  -v openpc_migration_profile=MIG-GREENFIELD-V1 <<'SQL' >/dev/null
\ir /workspace/migrations/postgres/candidate-index/0004_runtime_context_privileges.sql
\set openpc_migration_checksum :openpc_migration_0005_checksum
\ir /workspace/migrations/postgres/candidate-index/0005_governed_source_publication.sql
\set openpc_migration_checksum :openpc_migration_0006_checksum
\ir /workspace/migrations/postgres/candidate-index/0006_fact_bridge_admission_envelope.sql
\set openpc_migration_checksum :openpc_migration_0007_checksum
\ir /workspace/migrations/postgres/candidate-index/0007_source_fence_occurrences.sql

DO $readiness$
DECLARE
  function_identity text;
  schema_reference text;
  invalid_schema_reference text;
  rejected boolean;
  emitter_function_oid regprocedure := 'candidate.emit_outbox_event(openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,openpc.event_type,candidate.schema_reference,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes)'::regprocedure;
BEGIN
  FOREACH function_identity IN ARRAY ARRAY[
    'openpc.require_uuid_setting(text)',
    'openpc.current_participant_id()',
    'openpc.current_privacy_domain_id()',
    'openpc.current_operation_id()',
    'openpc.current_action_intent_id()',
    'openpc.matches_participant(uuid)',
    'openpc.matches_privacy(uuid)',
    'openpc.set_request_context(openpc.context_mode,uuid,uuid,openpc.uuid_v7,openpc.action_intent_id,boolean)',
    'openpc.assert_request_context(boolean)',
    'candidate.emit_outbox_event(openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,openpc.event_type,candidate.schema_reference,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes)'
  ] LOOP
    IF NOT has_function_privilege('openpc_indexer_writer', function_identity, 'EXECUTE') THEN
      RAISE EXCEPTION 'I06_GATE3_RUNTIME_FUNCTION_CLOSURE_MISSING: %', function_identity;
    END IF;
  END LOOP;
  IF (SELECT atttypid FROM pg_attribute
       WHERE attrelid='candidate.outbox_event'::regclass AND attname='schema_uri' AND NOT attisdropped)
       <> 'candidate.schema_reference'::regtype THEN
    RAISE EXCEPTION 'I06_GATE3_SCHEMA_REFERENCE_COLUMN_TYPE_INVALID';
  END IF;
  FOREACH schema_reference IN ARRAY ARRAY[
    'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateObserved',
    'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCheckpointCompleted',
    'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateInvalidated'
  ] LOOP
    PERFORM schema_reference::candidate.schema_reference;
  END LOOP;
  FOREACH invalid_schema_reference IN ARRAY ARRAY[
    'https://schemas.openpc.local/event-payloads.schema.json#/$defs/9Invalid',
    'https://schemas.example.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateObserved',
    'https://schemas.openpc.local/event-payloads.schema.json#/IndexerProjectionCandidateObserved'
  ] LOOP
    rejected := false;
    BEGIN
      PERFORM invalid_schema_reference::candidate.schema_reference;
    EXCEPTION
      WHEN SQLSTATE '23514' THEN rejected := true;
      WHEN OTHERS THEN RAISE;
    END;
    IF NOT rejected THEN
      RAISE EXCEPTION 'I06_GATE3_SCHEMA_REFERENCE_NEGATIVE_ACCEPTED: %', invalid_schema_reference;
    END IF;
  END LOOP;
  IF EXISTS (
    SELECT 1
      FROM pg_proc p,
           LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) acl
     WHERE p.oid=emitter_function_oid
       AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
  ) THEN
    RAISE EXCEPTION 'I06_GATE3_RUNTIME_FUNCTION_PUBLIC_EXECUTE';
  END IF;
  IF to_regprocedure('candidate.register_partition(openpc.uuid_v7,openpc.uuid_v7,openpc.uuid_v7,openpc.uuid_v7,openpc.sha256_bytes,text,text,openpc.uint64,openpc.uint64,boolean,openpc.cbor_payload,openpc.sha256_bytes)') IS NOT NULL
     OR to_regprocedure('candidate.lock_partition(openpc.uuid_v7,openpc.uuid_v7,openpc.uuid_v7,text,text)') IS NOT NULL
     OR EXISTS (
       SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog','information_schema')
     )
     OR NOT EXISTS (
       SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner
        WHERE p.oid=emitter_function_oid AND NOT p.prosecdef
          AND p.proconfig = ARRAY['search_path=pg_catalog, candidate, openpc']
          AND r.rolname='openpc_candidate_index_owner'
     )
     OR (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
          WHERE n.nspname='candidate' AND p.proname='emit_outbox_event') <> 1 THEN
    RAISE EXCEPTION 'I06_GATE3_RUNTIME_FUNCTION_OWNERSHIP_INVALID';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname = 'openpc_indexer_writer'
       AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole)
  ) THEN
    RAISE EXCEPTION 'I06_GATE3_RUNTIME_ROLE_PRIVILEGED';
  END IF;
  IF has_table_privilege('openpc_indexer_writer','candidate.source_profile','INSERT')
     OR has_table_privilege('openpc_indexer_writer','candidate.source_profile','UPDATE')
     OR has_table_privilege('openpc_indexer_writer','candidate.source_profile','DELETE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_profile','INSERT')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_profile','UPDATE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_profile','DELETE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_generation','INSERT')
     OR NOT has_table_privilege('openpc_indexer_writer','candidate.projection_generation','UPDATE')
     OR has_table_privilege('openpc_indexer_writer','candidate.projection_generation','DELETE') THEN
    RAISE EXCEPTION 'I06_GATE3_QUALIFICATION_REFERENT_PRIVILEGE_VIOLATION';
  END IF;
END
$readiness$;
SQL

readonly HOST_PORT="$(docker inspect --format '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' "${CONTAINER_NAME}")"
readonly DATABASE_URL="postgresql://openpc_indexer_writer:${POSTGRES_PASSWORD}@127.0.0.1:${HOST_PORT}/openpc_candidate_index"
readonly OWNER_DATABASE_URL="postgresql://postgres:${POSTGRES_PASSWORD}@127.0.0.1:${HOST_PORT}/openpc_candidate_index"
OPENPC_I06_GATE3_CANDIDATE_DATABASE_URL="${DATABASE_URL}" \
OPENPC_I06_GATE3_OWNER_DATABASE_URL="${OWNER_DATABASE_URL}" \
  "${HOME}/.cargo/bin/cargo" run --quiet --locked --jobs 2 -p openpc-indexer-adapter \
  --bin i06_gate3_candidate_store_proof | /usr/bin/tee "${RUST_PROOF_LOG}"
OPENPC_I06_GATE3_CANDIDATE_DATABASE_URL="${DATABASE_URL}" \
  "${HOME}/.cargo/bin/cargo" test --quiet --locked --jobs 2 -p openpc-indexer-adapter \
  store::tests::store_internal_outbox_json_cbor_proof_emits_exact_owned_ids \
  -- --exact --nocapture | /usr/bin/tee "${STORE_INTERNAL_PROOF_LOG}"

readonly -a RUNTIME_PSQL=(docker exec -i -e "PGPASSWORD=${POSTGRES_PASSWORD}" "${CONTAINER_NAME}" psql -X -v ON_ERROR_STOP=1 -q -h 127.0.0.1 -U openpc_indexer_writer -d openpc_candidate_index)
"${RUNTIME_PSQL[@]}" \
  -f /workspace/tests/integration/indexers/candidate-index-postgres18-proof.sql \
  | /usr/bin/tee "${SQL_PROOF_LOG}"

while IFS='|' read -r ROW SUFFIXES; do
  for SUFFIX in ${SUFFIXES}; do
    printf 'I06-G3-%s-%s\n' "${ROW}" "${SUFFIX}"
  done
done <<'ASSERTION_INVENTORY' | /usr/bin/sort >"${EXPECTED_ALL_IDS}"
M12-I01|P N-PARTICIPANT N-PRIVACY N-CROSS-TENANT
M12-I02|P N-OPERATION N-CORRELATION N-RESOURCE-RELABEL
M12-I03|P N-SOURCE-ID N-SOURCE-URN-TYPE N-SOURCE-URN-SUFFIX
M12-I04|P N-INDEXER-ID N-INDEXER-URN-TYPE N-INDEXER-URN-SUFFIX
M12-I05|P N-PROFILE-ID N-PLAN-ID N-RESOURCE-RELABEL
M12-I06|P N-GENERATION-ID N-GENERATION-URN-TYPE N-GENERATION-URN-SUFFIX
M12-I07|P N-CALLER-UUID N-RELABEL N-URN-TYPE N-URN-SUFFIX N-CROSS-TENANT
M12-I08|P N-PARTICIPANT N-PRIVACY N-GENERATION N-SOURCE-PROFILE N-PLAN-DIGEST N-SOURCE-ID N-PARTITION-ID N-RANGE N-CBOR N-BINDING-DIGEST
M13-I09|P N-SOURCE-PROFILE N-REORG-PROFILE N-PLAN N-SCHEMA N-GENERATION N-GENERATION-SOURCE N-GENERATION-SCHEMA N-UUID-SUBSTITUTION
M13-I10|P-EVENT-LOG P-STATE-CALL P-TRANSACTION-RECEIPT P-BLOCK-HEADER P-FULL-BLOCK-TRANSACTIONS N-EVENT-TYPE-MISSING N-EVENT-ADDRESS-MISSING N-NONEVENT-TYPE-PRESENT N-NONEVENT-ADDRESS-PRESENT N-STORE-SQL-DIVERGENCE
M14-I11|P N-BLOCK-ID N-BLOCK-HASH N-PARENT-HASH N-GENESIS-HASH N-URN-LEAK
M14-I12|P N-SOURCE-DIGEST N-FINALITY-DIGEST N-FINALITY-STATE N-CALLER-FINALITY
M14-I13|P N-EVENT-ID N-URN-TYPE N-URN-SUFFIX N-CROSS-PARTITION
M14-I14|P N-VARIANT N-SCHEMA N-NORMALIZED N-EVIDENCE N-KEY N-PAYLOAD N-DIGEST-PREFIX N-IMMUTABILITY
M14-I15|P N-CHECKPOINT-ID N-POSITION-CBOR N-POSITION-DIGEST N-CURSOR-DIGEST N-IMMUTABILITY
M14-I16|P-GENESIS P-SUCCESSOR N-BATCH-ID N-SEQUENCE N-BATCH-DIGEST N-PREDECESSOR N-GENESIS N-REPLAY-CONFLICT N-GAP
M14-I17|P-NONEMPTY P-EMPTY P-JSON-CBOR N-OBSERVATION-ORDER N-OBSERVATION-COUNT N-DECODE-MISSING-SOURCE-ID N-DECODE-MISSING-SEQUENCE N-DECODE-MISSING-ERROR-DIGEST N-DECODE-MISSING-EVIDENCE-DIGEST N-DECODE-SWAPPED-DIGESTS N-DECODE-MALFORMED-SOURCE-ID N-DECODE-MALFORMED-SEQUENCE N-DECODE-MALFORMED-ERROR-DIGEST N-DECODE-MALFORMED-EVIDENCE-DIGEST N-DECODE-REORDERED N-DECODE-DUPLICATE-SEQUENCE N-DECODE-COUNT N-DECODE-EXTRA-FIELD N-DECODE-EXTRA-ANCHOR N-DECODE-JSON-CBOR
M14-I18|P N-EVENT-ID N-PAYLOAD-CBOR N-PAYLOAD-DIGEST N-DATADIGEST N-JSON-CBOR
M14-I19|P N-AGGREGATE-ID N-AGGREGATE-TYPE N-SEQUENCE N-SOURCE N-SUBJECT N-ORDERING-KEY N-EVENT-ORDER
M15-I20|P N-MALFORMED-UUID N-CALLER-UUID N-OPENPC-URN N-RELABEL
M15-I21|P N-PARTITION N-SEQUENCE N-INVALIDATION-ID N-REPLACEMENT-SAME-TX N-REPLACEMENT-BEFORE-INVALIDATION
M15-I22|P N-EMPTY N-ORDER N-DUPLICATE N-UNKNOWN-CANDIDATE N-CROSS-PARTITION N-URN-TYPE N-URN-SUFFIX
M15-I23|P N-CHAIN N-GENESIS N-NETWORK N-SELECTOR N-BLOCK-NUMBER N-BLOCK-HASH N-PENDING-AUTHORITY N-OLD-ANCHOR-ABSENT N-SAME-ANCHOR N-RANGE
M15-I24|P N-RAW-DIGEST N-WIRE-PREFIX N-WIRE-VALUE N-URN-SUBSTITUTION N-EVIDENCE-IDENTITY-SUBSTITUTION
ASSERTION_INVENTORY

/usr/bin/sort >"${EXPECTED_SQL_IDS}" <<'SQL_ASSERTION_INVENTORY'
I06-G3-M12-I01-N-CROSS-TENANT
I06-G3-M12-I07-N-CALLER-UUID
I06-G3-M12-I07-N-CROSS-TENANT
I06-G3-M12-I08-N-PARTICIPANT
I06-G3-M12-I08-N-PRIVACY
I06-G3-M12-I08-N-GENERATION
I06-G3-M12-I08-N-SOURCE-PROFILE
I06-G3-M12-I08-N-PLAN-DIGEST
I06-G3-M12-I08-N-SOURCE-ID
I06-G3-M12-I08-N-PARTITION-ID
I06-G3-M12-I08-N-RANGE
I06-G3-M12-I08-N-CBOR
I06-G3-M12-I08-N-BINDING-DIGEST
I06-G3-M14-I11-N-BLOCK-ID
I06-G3-M14-I11-N-BLOCK-HASH
I06-G3-M14-I11-N-PARENT-HASH
I06-G3-M14-I13-N-EVENT-ID
I06-G3-M14-I13-N-CROSS-PARTITION
I06-G3-M14-I14-N-IMMUTABILITY
I06-G3-M14-I15-N-CHECKPOINT-ID
I06-G3-M14-I15-N-POSITION-CBOR
I06-G3-M14-I15-N-POSITION-DIGEST
I06-G3-M14-I15-N-IMMUTABILITY
I06-G3-M14-I18-N-EVENT-ID
I06-G3-M14-I18-N-PAYLOAD-CBOR
I06-G3-M14-I18-N-PAYLOAD-DIGEST
I06-G3-M15-I20-N-MALFORMED-UUID
I06-G3-M15-I20-N-CALLER-UUID
I06-G3-M15-I21-N-INVALIDATION-ID
SQL_ASSERTION_INVENTORY

/usr/bin/comm -23 "${EXPECTED_ALL_IDS}" "${EXPECTED_SQL_IDS}" >"${EXPECTED_RUST_IDS}"
/usr/bin/awk -F'|' '
  $1 == "I06_GATE3_ASSERTION" {
    if (NF != 4 || $2 != "RUST_STORE" || $4 != "PASS") exit 2;
    print $3;
  }
' "${RUST_PROOF_LOG}" "${STORE_INTERNAL_PROOF_LOG}" | /usr/bin/sort >"${ACTUAL_RUST_IDS}"
/usr/bin/awk -F'|' '
  $1 == "I06_GATE3_ASSERTION" {
    if (NF != 4 || $2 != "SQL_DATABASE" || $4 != "PASS") exit 2;
    print $3;
  }
' "${SQL_PROOF_LOG}" | /usr/bin/sort >"${ACTUAL_SQL_IDS}"
/usr/bin/grep -Fx 'I06_GATE3_ASSERTION_COUNT|RUST_STORE_BINARY|138|PASS' "${RUST_PROOF_LOG}" >/dev/null
[[ "$(/usr/bin/grep -Ec '^I06_GATE3_ASSERTION\|RUST_STORE\|I06-G3-M14-I(17-P-JSON-CBOR|17-N-DECODE-JSON-CBOR|18-N-JSON-CBOR)\|PASS$' "${STORE_INTERNAL_PROOF_LOG}")" -eq 3 ]]
/usr/bin/grep -Fx 'I06_GATE3_ASSERTION_COUNT|SQL_DATABASE|29|PASS' "${SQL_PROOF_LOG}" >/dev/null
[[ "$(/usr/bin/wc -l <"${EXPECTED_ALL_IDS}")" -eq 170 ]]
[[ "$(/usr/bin/wc -l <"${EXPECTED_RUST_IDS}")" -eq 141 ]]
[[ "$(/usr/bin/wc -l <"${EXPECTED_SQL_IDS}")" -eq 29 ]]
[[ "$(/usr/bin/wc -l <"${ACTUAL_RUST_IDS}")" -eq 141 ]]
[[ "$(/usr/bin/sort -u "${ACTUAL_RUST_IDS}" | /usr/bin/wc -l)" -eq 141 ]]
[[ "$(/usr/bin/wc -l <"${ACTUAL_SQL_IDS}")" -eq 29 ]]
[[ "$(/usr/bin/sort -u "${ACTUAL_SQL_IDS}" | /usr/bin/wc -l)" -eq 29 ]]
/usr/bin/diff -u "${EXPECTED_RUST_IDS}" "${ACTUAL_RUST_IDS}"
/usr/bin/diff -u "${EXPECTED_SQL_IDS}" "${ACTUAL_SQL_IDS}"
printf 'I06_GATE3_ASSERTION_COUNT|RUST_STORE|141|PASS\n'
{
  /usr/bin/tee "${ACTUAL_MERGED_IDS}" <"${ACTUAL_RUST_IDS}"
  /usr/bin/tee -a "${ACTUAL_MERGED_IDS}" <"${ACTUAL_SQL_IDS}"
} >/dev/null
/usr/bin/sort -o "${ACTUAL_MERGED_IDS}" "${ACTUAL_MERGED_IDS}"
[[ "$(/usr/bin/wc -l <"${ACTUAL_MERGED_IDS}")" -eq 170 ]]
[[ "$(/usr/bin/sort -u "${ACTUAL_MERGED_IDS}" | /usr/bin/wc -l)" -eq 170 ]]
/usr/bin/diff -u "${EXPECTED_ALL_IDS}" "${ACTUAL_MERGED_IDS}"
printf 'I06_GATE3_ASSERTION_COUNT|MERGED|170|PASS\n'

(
  cd "${REPOSITORY_ROOT}"
  OPENPC_I06_GATE3_RUST_PROOF_LOG="${RUST_PROOF_LOG}" \
    OPENPC_I06_GATE3_STORE_INTERNAL_PROOF_LOG="${STORE_INTERNAL_PROOF_LOG}" \
    OPENPC_I06_GATE3_SQL_PROOF_LOG="${SQL_PROOF_LOG}" \
    node --test \
      --test-name-pattern='M12-M15 runtime evidence closes the exact 170-ID bijection from complete runner logs' \
      tests/conformance/providers/i06-gate3-implementation.test.mjs
)

printf 'POSTGRES_IMAGE|%s\n' "${POSTGRES_IMAGE}"
printf 'MIGRATION|common-primitives.sql|%s\n' "$(/usr/bin/sha256sum "${REPOSITORY_ROOT}/migrations/postgres/common-primitives.sql" | /usr/bin/cut -d' ' -f1)"
printf 'MIGRATION|0001_initial.sql|%s\n' "$(/usr/bin/sha256sum "${REPOSITORY_ROOT}/migrations/postgres/candidate-index/0001_initial.sql" | /usr/bin/cut -d' ' -f1)"
printf 'MIGRATION|0002_forward_contract.sql|%s\n' "$(/usr/bin/sha256sum "${REPOSITORY_ROOT}/migrations/postgres/candidate-index/0002_forward_contract.sql" | /usr/bin/cut -d' ' -f1)"
printf 'MIGRATION|0003_gate3_candidate_contract.sql|%s\n' "${MIGRATION_0003_SHA}"
printf 'OWNED_RESOURCE_CLEANUP|PENDING_EXIT_TRAP\n'

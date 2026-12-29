#!/usr/bin/env bash
set -euo pipefail

project_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$project_root"
selected_project=''
selected_compose=''
selected_run=''
if [[ -n "${OPENPC_VERIFICATION_INSTALLATION_PROFILE:-}" ]]; then
  selected_run=${OPENPC_LOCAL_MODULE_RUN_DIRECTORY:?Selected run directory required}
  selected_settings=$(node --input-type=module - "$selected_run" <<'NODE'
import { readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { selectedInstallation } from './scripts/operations/selected-installation.mjs';
import { verifyRetainedInstallationSync } from './scripts/operations/installation-context.mjs';
const run = process.argv[2];
if (!selectedInstallation || realpathSync(run) !== run || selectedInstallation.codeRoot !== process.cwd())
  throw Error('Selected packaging installation differs');
const state = JSON.parse(readFileSync(join(run, 'state.json')));
if (state.kind !== 'CLEAN_INSTALL') throw Error('Selected clean run required');
verifyRetainedInstallationSync(selectedInstallation, run, state.binding.profileDigest);
if (selectedInstallation.composeFiles.length !== 1 || /[\r\n]/u.test(selectedInstallation.composeFiles[0].path))
  throw Error('Selected Compose file differs');
console.log(selectedInstallation.project);
console.log(selectedInstallation.composeFiles[0].path);
NODE
  )
  mapfile -t selected_values <<< "$selected_settings"
  [[ ${#selected_values[@]} == 2 ]] || { echo 'Invalid selected installation' >&2; exit 1; }
  selected_project=${selected_values[0]}
  selected_compose=${selected_values[1]}
fi
reuse_initialization=${OPENPC_LOCAL_MODULE_REUSE_INITIALIZATION:-0}
skip_initialization=${OPENPC_LOCAL_MODULE_SKIP_INITIALIZATION:-$reuse_initialization}
package_profile=${OPENPC_LOCAL_MODULE_PACKAGE_PROFILE:-foundation}
case "$package_profile" in foundation|ptv|normal-events|privacy-explorer) ;; *) printf '%s\n' 'Unsupported local module package profile' >&2; exit 64 ;; esac
if [[ "$reuse_initialization" != '0' && "$reuse_initialization" != '1' ]]; then
  printf '%s\n' 'OPENPC_LOCAL_MODULE_REUSE_INITIALIZATION must be 0 or 1' >&2
  exit 64
fi
if [[ "$skip_initialization" != '0' && "$skip_initialization" != '1' ]]; then
  printf '%s\n' 'OPENPC_LOCAL_MODULE_SKIP_INITIALIZATION must be 0 or 1' >&2; exit 64
fi
installation_id=${OPENPC_LOCAL_MODULE_INSTALLATION_ID:-}
if [[ -n "$installation_id" ]]; then
  if [[ ("$package_profile" != normal-events && "$package_profile" != privacy-explorer) ||
        -n "$selected_run" || -n "${OPENPC_LOCAL_MODULE_INITIAL_RUN_ID:-}" ||
        "$reuse_initialization" != 0 || "$skip_initialization" != 1 ||
        -n "${OPENPC_LOCAL_MODULE_SUCCESSOR_VERSION:-}" ||
        ! "$installation_id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
    printf '%s\n' 'Standalone packaging requires a combined profile, signed installation ID, skipped init and no run or successor' >&2
    exit 64
  fi
fi
if [[ "$package_profile" == 'normal-events' || "$package_profile" == 'privacy-explorer' ]]; then
  if [[ -n "${OPENPC_LOCAL_MODULE_INITIAL_RUN_ID:-}" ]]; then
    if [[ "$reuse_initialization" != '0' || "$skip_initialization" != '1' || -n "${OPENPC_LOCAL_MODULE_SUCCESSOR_VERSION:-}" || ! "$OPENPC_LOCAL_MODULE_INITIAL_RUN_ID" =~ ^[0-9]{8}T[0-9]{9}Z-[a-f0-9]{8}$ ]]; then
      printf '%s\n' 'Initial combined packaging requires a fresh run, skipped init and no successor' >&2
      exit 64
    fi
  elif [[ -z "$installation_id" && ("$reuse_initialization" != '1' || "$skip_initialization" != '1' || -z "${OPENPC_LOCAL_MODULE_SUCCESSOR_VERSION:-}") ]]; then
    printf '%s\n' 'Provide the fresh installation ID or use retained initialization with skipped init and an explicit successor version' >&2
    exit 64
  fi
  temporary_root=${OPENPC_LOCAL_MODULE_TMP_ROOT:-"$project_root/Agents/tmp/$package_profile"}
  # The retained PTV repeat preserves the enabled event module in this cohort.
  # Its artifacts stay in its own feature root, without changing package scope.
  case "$temporary_root/" in
    "$project_root/Agents/tmp/$package_profile/"*|"$project_root/Agents/tmp/PTV-tmp/"*) ;;
    *) [[ -n "$selected_run" && "$temporary_root/" == "$selected_run/"* ]] || { printf '%s\n' 'Retained cohort packaging temporaries must stay under a supported feature root' >&2; exit 64; } ;;
  esac
else
  temporary_root=${OPENPC_LOCAL_MODULE_TMP_ROOT:-"$project_root/Agents/tmp"}
fi
mkdir -p "$temporary_root"
temporary_root=$(realpath -- "$temporary_root")
case "$temporary_root/" in
  "$project_root/Agents/tmp/"*) ;;
  *) [[ -n "$selected_run" && "$temporary_root/" == "$selected_run/"* ]] || { printf '%s\n' 'Module packaging temporaries must stay under Agents/tmp' >&2; exit 64; } ;;
esac
if [[ "$package_profile" == 'normal-events' || "$package_profile" == 'privacy-explorer' ]]; then
  case "$temporary_root/" in
    "$project_root/Agents/tmp/$package_profile/"*|"$project_root/Agents/tmp/PTV-tmp/"*) ;;
    *) [[ -n "$selected_run" && "$temporary_root/" == "$selected_run/"* ]] || { printf '%s\n' 'Resolved retained packaging path escapes supported feature roots' >&2; exit 64; } ;;
  esac
fi
task_dir=$(mktemp -d "$temporary_root/module-release.XXXXXX")
container_id=''
compose_command=(docker compose --project-name "${selected_project:-openpc-local}")
if [[ -n "${OPENPC_LOCAL_MODULE_COMPOSE_ENV_FILE:-}" ]]; then compose_command+=(--env-file "$OPENPC_LOCAL_MODULE_COMPOSE_ENV_FILE"); fi
if [[ -n "$selected_compose" ]]; then
  compose_command+=(-f "$selected_compose")
  if [[ -n "${OPENPC_LOCAL_MODULE_COMPOSE_PIN_FILE:-}" ]]; then
    printf '%s\n' 'A selected installation cannot use an unbound Compose override' >&2; exit 64
  fi
elif [[ -n "${OPENPC_LOCAL_MODULE_COMPOSE_PIN_FILE:-}" ]]; then
  compose_command+=(-f "$project_root/compose.yaml" -f "$OPENPC_LOCAL_MODULE_COMPOSE_PIN_FILE")
fi
selected_image() {
  local service=$1
  if [[ -n "${OPENPC_LOCAL_MODULE_IMAGE_INVENTORY_FILE:-}" ]]; then
    node --input-type=module - "$OPENPC_LOCAL_MODULE_IMAGE_INVENTORY_FILE" "$service" <<'NODE'
import { readFileSync } from 'node:fs';
const image = JSON.parse(readFileSync(process.argv[2], 'utf8'))[process.argv[3]];
if (!/^sha256:[0-9a-f]{64}$/u.test(image ?? '')) throw new Error('Missing exact package image pin');
process.stdout.write(image);
NODE
  else
    printf 'openpc-dev/%s:local' "$service"
  fi
}
cleanup() {
  if [[ -n "$container_id" ]]; then docker rm -f "$container_id" >/dev/null 2>&1 || true; fi
  rm -rf "$task_dir"
}
trap cleanup EXIT
mkdir -p "$task_dir/files"

# Node's pinned production toolchain reads the same typed inventory as the
# signer. Do not duplicate native filenames or silently omit a required owner.
package_files=$(node --input-type=module - "$package_profile" <<'NODE'
import { localModulePackageFiles } from './deploy/local/module-package-profile.ts';
for (const file of localModulePackageFiles(process.argv[2])) {
  process.stdout.write(`${file.service}\t${file.source}\t${file.name}\n`);
}
NODE
)
while IFS=$'\t' read -r service source name; do
  image=$(selected_image "$service")
  if [[ ! -f "$task_dir/$service.image" ]]; then
    docker image inspect --format '{{.Id}}' "$image" > "$task_dir/$service.image"
  fi
  image_id=$(cat "$task_dir/$service.image")
  container_id=$(docker create "$image_id")
  docker cp "$container_id:$source" "$task_dir/files/$name"
  docker rm "$container_id" >/dev/null
  container_id=''
done <<< "$package_files"
# The UI is delivered as an image, not claimed to be inside the shared backend
# tar. Keep the UI image digest in signed provenance for both profiles.
if [[ "$package_profile" == "normal-events" || "$package_profile" == "privacy-explorer" ]]; then
  ui_service=${OPENPC_LOCAL_MODULE_UI_SERVICE:-admin-web}
  case "$ui_service" in admin-web) ;; *) printf '%s\n' 'Unsupported UI delivery service' >&2; exit 64 ;; esac
  docker image inspect --format '{{.Id}}' "$(selected_image "$ui_service")" > "$task_dir/$ui_service.image"
fi
tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
  -cf "$task_dir/openpc-local-package.tar" -C "$task_dir/files" .
node --input-type=module - "$task_dir" <<'NODE'
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const root = process.argv[2];
const hash = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');
const services = readdirSync(root).filter(name => name.endsWith('.image')).sort().map(name => name.slice(0, -'.image'.length));
const files = readdirSync(join(root, 'files')).sort().map((name) => ({ name, sha256: hash(join(root, 'files', name)) }));
const images = Object.fromEntries(services.map((service) => [service, readFileSync(join(root, `${service}.image`), 'utf8').trim()]));
writeFileSync(join(root, 'inventory.json'), JSON.stringify({ artifactDigest: `sha256:${hash(join(root, 'openpc-local-package.tar'))}`, files, images }));
NODE

if [[ "$skip_initialization" == '0' ]]; then
  "${compose_command[@]}" run --rm --no-deps init
fi
"${compose_command[@]}" run --rm --no-deps \
  -v "$task_dir:/inputs:ro" \
  -e OPENPC_POLICY_CORE_BIN=/inputs/files/openpc-policy-evaluator \
  -e "OPENPC_LOCAL_MODULE_REUSE_INITIALIZATION=$reuse_initialization" \
  -e "OPENPC_LOCAL_MODULE_PACKAGE_PROFILE=$package_profile" \
  -e "OPENPC_LOCAL_MODULE_SUCCESSOR_VERSION=${OPENPC_LOCAL_MODULE_SUCCESSOR_VERSION:-}" \
  -e "OPENPC_LOCAL_MODULE_INSTALLATION_ID=$installation_id" \
  -e "OPENPC_LOCAL_MODULE_INITIAL_RUN_ID=${OPENPC_LOCAL_MODULE_INITIAL_RUN_ID:-}" \
  -e "OPENPC_LOCAL_MODULE_SIGNER_TTL_MS=${OPENPC_LOCAL_MODULE_SIGNER_TTL_MS:-31536000000}" \
  init /app/adapters/module-release-build.mjs

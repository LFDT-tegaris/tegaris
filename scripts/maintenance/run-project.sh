#!/usr/bin/env bash
# One local entrypoint for exact toolchains and bounded execution.
# Example: bash scripts/maintenance/run-project.sh -- pnpm install --frozen-lockfile --ignore-scripts
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ ${1:-} != --profile ]]; then set -- --profile focused "$@"; fi
if [[ -n ${OPENPC_HEAVY_LOCK_OWNER_PID:-} ]]; then
  set -- "$1" "$2" --reuse "${@:3}"
fi
exec bash "$directory/run-bounded.sh" "$@"

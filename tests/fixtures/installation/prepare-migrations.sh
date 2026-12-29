#!/usr/bin/env bash
set -euo pipefail
umask 077

out=${OPENPC_TEST_MIGRATION_ROOT:?Choose a new absolute fixture directory}
[[ $out == /* && ! -e $out && ! -L $out ]] || exit 64

# Verify both archives and the installer inventory before reading their contents.
python3 scripts/migrations/history.py --extract "$out"
compact=migrations/postgres/compact-v1
tar -xJf "$compact/explorer/generation.tar.xz" -C "$out" --no-same-owner
while read -r digest path; do
  case "$path" in
    compact-v1/explorer/control-api/*.sql|compact-v1/explorer/identity/*.sql)
      source="migrations/postgres/$path"
      destination="$out/migrations/postgres/${path#compact-v1/explorer/}"
      [[ ! -e $destination ]] || exit 65
      cp "$source" "$destination"
      printf '%s  %s\n' "$digest" "$destination" | sha256sum --check --status
      ;;
  esac
done < "$compact/INSTALL.sha256"
tar -xzf "$compact/inputs.tar.gz" -C "$out" --no-same-owner compact-v1/control.sql

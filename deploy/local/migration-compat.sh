# Fact and candidate stores retain their original migration journals.
psql_base() {
  psql -X -q -v ON_ERROR_STOP=1 -h "${PGHOST:?}" -U "${PGUSER:?}" -d "${PGDATABASE:?}" "$@"
}

ensure_ledger() {
  psql_base -c 'CREATE SCHEMA IF NOT EXISTS openpc_local; CREATE TABLE IF NOT EXISTS openpc_local.migration(path text PRIMARY KEY, sha256 text NOT NULL CHECK (sha256 ~ '\''^[0-9a-f]{64}$'\''), applied_at timestamptz NOT NULL DEFAULT clock_timestamp());'
}

ledger_digest() {
  printf '%s\n' "SELECT sha256 FROM openpc_local.migration WHERE path=:'path';" |
    psql_base -At -v path="$1"
}

emit_ledger_insert() {
  printf '%s\n' \
    '' \
    'RESET ROLE;' \
    "INSERT INTO openpc_local.migration(path,sha256) VALUES (:'path',:'digest');"
}

apply_file() {
  path="$1"
  digest="$(sha256sum "$path" | cut -d ' ' -f 1)"
  prior="$(ledger_digest "$path")"
  if [ -n "$prior" ]; then
    [ "$prior" = "$digest" ] || { echo "migration digest drift: $path" >&2; exit 1; }
    return
  fi
  { cat "$path"; emit_ledger_insert; } |
    psql_base -1 -v path="$path" -v digest="$digest"
}

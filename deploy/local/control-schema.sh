# New forward migrations need an explicit order and a new reference catalog.
# Never silently skip an added SQL file or replay a generation anchor.
package_digest=43e44868abd355570c6d92fc30389cae9ae8f3a0397f0ba05770cef3b6ae4a3a
compact=/migrations/postgres/compact-v1
(
  cd /
  printf '%s  %s\n' "$package_digest" "$compact/CHECKSUMS" | sha256sum --check --strict --status || exit 1
  sha256sum --check --strict --status "$compact/CHECKSUMS" || exit 1
  set -- migrations/postgres/identity/*.sql migrations/postgres/control-api/*.sql migrations/postgres/policy/*.sql
  [ "$#" -eq 3 ] || exit 1
) || { echo 'Control installation package mismatch or unexpected migration' >&2; exit 1; }

# Create roles, load the catalogue and verify it before committing the receipt.
psql_base -1 -v package_digest="$package_digest" \
  -v identity_password="$runtime_password" -v participant_password="$participant_runtime_password" \
  -v policy_password="$policy_runtime_password" -v api_password="$control_api_runtime_password" \
  -v worker_password="$control_worker_runtime_password" -v source_password="$source_control_password" \
  -f "$compact/install.sql"

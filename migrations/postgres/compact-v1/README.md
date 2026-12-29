# Compact local control database

The local installer uses PostgreSQL 18.6, UTF-8, the database and bootstrap
role `openpc_control`, and pgcrypto 1.4. Fact and candidate-index stores keep
their own SQL histories.

## Installation

Use this package for a fresh installation or an exact repeat. Keep an
existing database with the installer that created its migration receipts.

Each migration job mounts the source read-only at `/source`. Before reading
credentials, [migrate.sh](../../../deploy/local/migrate.sh) checks the
[installation inventory](INSTALL.sha256) against its pinned digest. It expands
[the ten compressed inputs](inputs.tar.gz) on a private `/migrations` tmpfs.
They are the original control SQL, three generation anchors, three journals
and three snapshots. The job copies the remaining listed inputs, including
the [four additional Fact migrations](facts/), to their original logical
paths. This keeps every stored receipt path stable.

The [fresh installer](install.sql) applies the eight [Explorer migrations](explorer/)
in order, Identity first and Control API second. It then applies the
[public configuration verifier](0273_public_operations_source.sql) and
checks the resulting catalog within the same transaction.
The [generation archive](explorer/generation.tar.xz) preserves the corresponding
journals and snapshots for reference. Do not replay them on an existing database.

Inspect all fresh inputs offline in a new directory before installation.

```sh
python3 scripts/migrations/history.py --fresh /path/to/new-review-directory
```

The extracted control SQL is under `migrations/postgres/compact-v1/control.sql`.
Keep the installation inventory and the original control package receipt
distinct. The inventory protects transport and file selection. The receipt
covers the original execution inputs.

[The control installer](../../../deploy/local/control-schema.sh) checks its
pinned [manifest](CHECKSUMS) and refuses extra SQL in the three generation
directories. It runs [install.sql](install.sql) in a single transaction.

- **Empty database.** Create the original roles, schema, grants, functions and
  72 initial action definitions from the packaged `control.sql`. Restore the
  original expressions, load service roles and the action catalogue, then
  verify the resulting database. The transaction records one receipt for
  the manifest. A fresh installation never claims to have replayed 559 files.
- **Repeat installation.** Verify the receipt and the existing catalogue
  before applying the normal role and action configuration again.
- **Any other database.** Stop before applying service grants. Keep the
  database with its matching installer. Never insert or rename receipts
  to make a history match.

The [outer installer](../../../deploy/local/migrate.sh) still binds
installation-specific verifier keys separately. No passwords, keys, business
rows, issued identities or active policies are part of this package.

Take a compatible backup before changing releases.
A logical PostgreSQL dump can change expressions and physical column positions.
A database restored from such a dump needs separate validation. Do not use
the expressions file as a general repair tool.

## What the comparison checks

[The catalogue query](catalog.sql) records literal function bodies and
definitions, table and column properties, constraints, triggers, indexes,
views, row security, policies, extension ownership, roles, memberships and
effective privileges. It orders grants by grantor, grantee and privilege.
Fleet creates scoped roles after installation. The query separates their
variable names and expected membership edges from static service grants.
Fleet retains responsibility for authenticating each source and marker.

[Verification](verify.sql) checks the catalogue against a historical replay
including all eight Explorer migrations. All 866 functions, their owners
and privileges must match, including the [installation source verifier](../../../services/control-api/src/configuration/operations/source-authentication-guards.mjs).
The check covers all 165 built-in actions and their semantic digests.
Registration timestamps, cluster-local OIDs and password salts vary between
independent installations.

PostgreSQL can flatten nested expressions when it reads its own dump.
[The source declarations](expressions.sql) preserve 120 checks and five
policies whose expressions changed on reparse. Each source comment gives the
archived path and zero-based character offset. Three temporary `__retired`
columns preserve the original positions of surviving columns. These columns
are dropped during creation.

## Inspect the original inputs

From the repository root, use Python 3 with the standard lzma module.

```sh
python3 scripts/migrations/history.py
python3 scripts/migrations/history.py --extract /path/to/new-history-directory
```

The first command checks the package, the 25 MB source budget, the historical
archive and the full migration inventory. The second also writes the original
1,131 files under `migrations/` and the three original migration scripts under
`deploy/local/` in a new directory. Allow about 726 MB for extraction. Neither
command connects to a database. The installer never extracts the historical archive.

The archive contains only the three original Drizzle directories and the
historical scripts listed in [history.sha256](history.sha256). The verifier
uses the unchanged Fact, candidate-index and common inputs from the checkout.

## Prepare an expanded source copy

The original history ends before Explorer. In a new directory, extract the
original files, add the eight migrations and overlay the updated Drizzle
journals and snapshots. Run from the repository root.

```sh
out=/path/to/new-expanded-directory
python3 scripts/migrations/history.py --extract "$out" &&
  cp -R migrations/postgres/compact-v1/explorer/identity migrations/postgres/compact-v1/explorer/control-api "$out/migrations/postgres/" &&
  tar -xJf migrations/postgres/compact-v1/explorer/generation.tar.xz -C "$out" &&
  cp deploy/local/control-roles.sql deploy/local/action-catalog.sql deploy/local/candidate-roles.sql "$out/deploy/local/"
```

For migration generation use this expanded `migrations/` in place of the
compact directory in a disposable source copy. Keep both Control API files
numbered 0199. The historical installer includes the CIGL retry file even
though the journal omits it. The `db:generate` commands reject the compact
tree and check for the required journal entries in the expanded copy.
New migrations need an explicit installation order and a verified successor
package.

## Reproduce the comparison

1. Use two independent clusters with the same PostgreSQL build. Run the
   historical installer on one and the compact installer on the other.
   Use the same synthetic installation inputs.
2. In each control database run [catalog.sql](catalog.sql) and select from
   `pg_temp.compact_objects` in the same transaction. Compare rows by kind
   and definition. Compare action definitions excluding `registered_at`.
   Run `psql -X -v ON_ERROR_STOP=1 -1 -f migrations/postgres/compact-v1/verify.sql`
   on both databases.
3. Compare schema-only dumps and role dumps without passwords. PostgreSQL
   can list the same policy grantees in different orders. Check the actual
   `pg_policy.polroles` arrays by role name as well. Compare migration
   receipts separately for each installation type.
4. Repeat installation and check that receipt timestamps, action registration
   timestamps and grants stay unchanged. Compare the Fact and candidate-index
   schema, role and ledger outputs independently.

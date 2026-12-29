# Focused checks

Before the full policy and native trace checks, follow [private trace qualification](../policies/modules/README.md#private-trace-qualification). The source archive contains the signed commitments and runtime manifests. Full trace verification requires the original external package.

Run these checks individually from the repository root. Each result covers
only the selected check.

## Migration fixtures

`pnpm run test:unit` prepares the migration files in its temporary directory.
`pnpm run test:portable:policy` also prepares them when run separately. This requires
Python 3 with LZMA support, GNU tar with xz and gzip, and `sha256sum`. The fixture reads
the checked-in archives without starting PostgreSQL or applying SQL.

For Identity, policy, recovery or Runtime checks that read migrations,
prepare the files once in the same shell. Use a new absolute path in a
private scratch directory.

```sh
export OPENPC_TEST_MIGRATION_ROOT="$(mktemp -d)/migration-sources"
pnpm run test:prepare-migrations
```

The [fixture helper](fixtures/installation/prepare-migrations.sh) verifies
the [compact package](../migrations/postgres/compact-v1/README.md) and expands
the historical sources for predecessor checks, the Explorer SQL and matching
journals and snapshots, and the compact SQL for profile admission. Keep
these files outside the installer source tree. Unset
`OPENPC_TEST_MIGRATION_ROOT` when the focused checks are complete.

## Identity and privacy

With the workspace dependencies installed, verify the pending delivery
projection and run the Control API privacy tests.

```sh
pnpm --filter @openpc/identity-service run pending-delivery:verify
pnpm --filter @openpc/control-api run test:b4
```

The separate [pending delivery integration check](integration/identity/run-p00-pending-delivery.mjs)
uses PostgreSQL. Review its database and environment requirements before running it.

## Chain reorganizations

The [Fact store](../services/fact-service/src/store/reorg.rs) invalidates
the affected generation before admitting a replacement. The replacement
must use a distinct generation. An invalidated, reorged or superseded
generation must never become eligible again.

## Recovery

Follow the [isolated recovery rehearsal](../ops/runbooks/i09-local-recovery-rehearsal.md)
for the database restore and Valkey checks. The rehearsal owns its Compose
project. The [migration plan](../config/qualification/i09-recovery-store-plan.json)
lists the migration files covered by this fixture.

The [profile checks](recovery/i09-profile-auth.test.mjs) authenticate the
three signed recovery and capacity profiles and reject substitutions. Some signed records name
retired Compose files. Keep those bytes intact. The rehearsal reads the
[recovery fixture](fixtures/installation/i09-recovery.compose.yaml) directly.

## Dependency inventories

Run `pnpm run licenses` and `pnpm run sbom` for the current workspace inventories.
Keep `artifacts/i01/` local because dependency metadata can include absolute
paths. These inventories alone do not establish redistribution rights.

## Historical checks

The standalone [Fact store checks](integration/facts/fact-store.test.mjs)
use PostgreSQL and the checked-in admission fixtures. Run from an isolated
Git checkout with Docker, Rust and the workspace dependencies available.

```sh
bash scripts/maintenance/run-bounded.sh --profile database -- \
  node --import tsx --test tests/integration/facts/fact-store.test.mjs
```

The [distribution guide](../docs/source-distribution.md) lists the private
evidence excluded from a source archive. Original delivery qualification
and integration checks that authenticate external installation sources
require the corresponding C17 package and receipt. Keep them outside the
public tree.

# Local recovery rehearsal

Use this drill to check synthetic backup and restore against the
[recovery plan](../../config/qualification/i09-recovery-store-plan.json).
It covers the migrations in that plan. It does not validate a live upgrade.

## Preconditions

- Use Node `24.19.0` and pnpm `11.20.0`. The runner loads Node from
  `$HOME/.nvm/nvm.sh`. Install Docker Compose, Bash, jq, OpenSSL and sha256sum.
- Set `OPENPC_I09_TMP_ROOT` to a new, private, writable absolute directory
  outside the checkout. Set `DOCKER_CONFIG` to your Docker configuration directory.
- Use a dedicated local Docker environment. The runner creates its own
  [Compose project](../../tests/fixtures/installation/i09-recovery.compose.yaml)
  with `control-pg`, `fact-pg`, and `candidate-index-pg` plus a TLS-enabled
  Valkey instance. Do not start the application stack for this drill.

## Drill

From the repository root, run the [rehearsal](../../tests/recovery/run-i09-local-rehearsal.sh).

```sh
/usr/bin/bash --noprofile --norc tests/recovery/run-i09-local-rehearsal.sh
```

The runner expands the [migration fixtures](../../tests/README.md#migration-fixtures)
under the rehearsal directory before allocating services. Allow space for
the expanded history and install Python 3 with LZMA support and GNU tar with
xz and gzip. The runner checks migration digests, authenticates the V2 profile and creates
temporary credentials. It restores each database into a separate target with
the suffix `_i09_restored`, checks that the old writer cannot log in and
verifies that Valkey starts empty with persistence disabled.

Require a successful exit and a fresh `$OPENPC_I09_TMP_ROOT/i09-recovery-result.json`.
Check for `status` equal to `PASS`, profile `OPENPC-I09-LOCAL-MIGRATION-RECOVERY-V2`,
three database results, `oldWriterExcluded` set to `true` and cleanup status
`PASS_ZERO_CONTAINER_AND_VOLUME_RESIDUE`. The runner removes its own containers
and volumes. Keep the result and database dumps private.

## Failure handling

On failure, preserve the private run directory and check the first error.
Scope any cleanup to the project created by this run. Do not discard evidence
or retry with production data or credentials. Production recovery, RTO/RPO
and external acceptance remain `NOT_PROVEN_OPEN`.

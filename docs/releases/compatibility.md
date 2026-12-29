# Compatibility and release decisions

Tegaris v0.10.0 requires fresh storage. The table compares its database layout with the [earlier Tegaris source](https://github.com/LFDT-tegaris/tegaris/tree/582b232d470f044d69440f2b99c722c736d08bc8).

## Installation and persistence

The supported path starts with empty storage and the
[compact package](../../migrations/postgres/compact-v1/README.md).
Retain the previous installer and receipts for existing databases.
No upgrade or downgrade procedure has been qualified.

| Area             | Source reference                        | v0.10.0                                | Decision                                                      |
| ---------------- | --------------------------------------- | -------------------------------------- | ------------------------------------------------------------- |
| Control API 0208 | Public operations source authentication | PTV provider fence                     | Never match migration records by ordinal alone.               |
| Identity 0245    | Runtime profile approval resume         | Scoped invitation authority            | Review approval continuation and recovery before any upgrade. |
| Fact             | 18 SQL files                            | Same 18 and four additional migrations | Preserve ordering and verify the installed ledger.            |
| Candidate index  | Nine SQL files                          | Same nine files                        | Verify all nine receipts.                                     |

The first two rows compare entries in different database histories.
Substituting a file would invalidate an existing receipt. The reference
also contains Identity recovery functions such as
`platform_recovery_completion_admission_current` that are absent by name
from the expanded v0.10.0 SQL. This comparison cannot establish equivalent
behavior. Review the callers and transactions before attempting migration.

## Installation authentication

For fresh installations, [verify the shipped schema and five profiles](../operations/installation-source.md#verify-the-public-files).
The installer and database both validate `PUBLIC_OPERATIONS_SOURCE_V1`
against release pins. The compact installer applies the verifier after
the Explorer migrations. It preserves historical receipts and rejects a
different package digest on repeat. This does not establish compatibility
with previously stored records. Original delivery qualification still
requires the private receipt and manifest.

## Release review

1. Confirm the version and the supported console and RPC journeys with maintainers.
2. Verify contributor rights, individual DCO sign-offs, asset permissions
   and [license declarations](../../LICENSING.md). Preserve both license texts,
   modification notices and the font license.
3. Run the [source checks](../development/testing.md#check-the-source-tree)
   and record results against the exact revision. Verify installation and
   recovery separately in the target environment.
4. Confirm the [security team](../../SECURITY.md#security-response-team),
   private intake, responder coverage and confidential fix access.
5. Obtain independent reproduction and approval under the
   [release process](../../RELEASE.md). Keep published tags and assets immutable.

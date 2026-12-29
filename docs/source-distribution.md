# Preparing a source distribution

## Before sharing

Confirm the [license and redistribution rights](../LICENSING.md) and provide
a [private reporting channel](../SECURITY.md). Review bundled assets,
screenshots, example addresses and transaction hashes for information that
could identify a person, wallet or deployment.

The [artifact lock](../config/toolchain/artifact-lock.json) records twenty tool
identities without local checkout or Docker paths. Use its exact bytes for
[initialization and module packaging](../deploy/local/README.md#prepare-module-releases).
Keep existing installations on the lock used to sign their modules.

The historical scanner policy and its signed receipt belong to the private
qualification archive. The published recovery and capacity profiles retain
their original signatures. For a new release, collect current dependency
inventories and scanner evidence against that release's inputs.

Export the reviewed tree without private repository history. Earlier
tags can include records excluded from the current tree.

## Keep required inputs together

- Include the [schema](../config/schema/effective-configuration.schema.json)
  and [profiles](../config/profiles/). The [operations source authenticator](../scripts/operations/installation-source-authentication.mjs)
  checks the public files using release pins. Only original delivery
  qualification requires the private receipt and package manifest.
  Keep both out of the archive.
- Preserve the [qualification records](../config/qualification/) with their
  original filenames. The [profile verifier](../tests/recovery/i09-profile-auth.mjs)
  checks the allowed paths, purposes, file digests and signatures.
- Include the [runtime module inputs](../policies/modules/README.md), migrations,
  dependency locks and operational helpers. Several services import code
  directly from [scripts/operations](../scripts/operations/).

## Check the archive boundaries

[Git attributes](../.gitattributes) exclude the delivery receipt and package
manifest under `config/source-authentication/` from `git archive`. The archive
also omits historical Runtime qualification fixtures and results, the
checks that compare them with private evidence, the original Git-bound
Fact verifier and the predecessor tool that builds from private Git history.
The original trace authority catalog and trace semantic corpus are private qualification
inputs. Their commitments are retained. Reconstruct the two datasets only
in a separate [qualification checkout](../policies/modules/README.md#private-trace-qualification).
The standalone [Fact checks](../tests/integration/facts/fact-store.test.mjs)
cover the live lifecycle and admission fixtures without claiming historical
qualification. Copying the working directory directly includes private files.

## Source qualification

The [public source checks](operations/installation-source.md#verify-the-public-files)
verify the shipped bytes and canonical profiles against pinned digests.
This does not grant installation authority or prove possession of the
original delivery.

For full delivery qualification, set `OPENPC_C17_PACKAGE_ROOT` to the
absolute path of the authenticated unpacked package. It must contain
`PACKAGE_MANIFEST.json`, the original specifications and the source catalogs.
The parent directory must contain `OPENPC_C17_DELIVERY_RECEIPT.json`.
Run `pnpm run test:c17` to check the original inputs, module sources and
Kubernetes templates. Missing or invalid inputs fail this command. Keep
these inputs outside the public tree.

## Prepare a clean copy

Review staged, unstaged and untracked files before selecting a commit.
A Git archive omits uncommitted work, including new files required by the build.
Once the reviewed commit contains the entire distribution, run these commands
from the repository root to inspect its contents without creating an archive.

```sh
git status --short --untracked-files=all
git rev-parse HEAD
git ls-tree -r --name-only HEAD
```

Export only that reviewed commit with `git archive`. Inspect the resulting
archive separately before publishing it. For a new repository, start fresh
history from the extracted files. Copying the original Git history would
also expose files deleted during cleanup.

Keep local environment files, wallets, browser profiles, database volumes,
build caches, test results and private records outside the export. In particular,
keep the [Event reader](../scripts/operations/event-reader/README.md) home
private. Select its home outside the source tree.
Include the [environment template](../.env.example) only.
Ignore rules do not exclude files already tracked by Git.

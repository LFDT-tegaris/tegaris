# Installation configuration sources

Use the schema, profiles, compact migrations and installer from the same
tag. Keep original filenames and line endings. [Git attributes](../../.gitattributes)
preserve exact bytes for inputs that contribute to a digest.

For offline review, use the [compact migration guide](../../migrations/postgres/compact-v1/README.md).
It explains how to inspect the package and expand the historical inputs
without applying SQL. The historical files are for review. A fresh install
uses the compact package and an empty control database.

The [source distribution guide](../source-distribution.md#source-qualification)
distinguishes verification of shipped content from full qualification of
the original delivery. The latter requires privately held evidence outside
this repository. Do not invent a receipt or replace a missing signed file.

## Verify the public files

With the pinned Node.js toolchain and workspace dependencies installed,
run this command from the source root.

```sh
node --import tsx scripts/operations/installation-config.mjs --verify-public-sources
```

Expect `SOURCE_AUTHENTICATED` and five profile identities. A changed byte,
a profile under the wrong name or a missing file fails the check. Restore
the file from a trusted copy of the same release. Do not update the pins
to match a local edit. The verifier relies on the integrity of the release
you obtained. It cannot verify its own origin.

`startupAllowed` stays false. This command checks files without writing
to a database or approving a site configuration.

## Files supplied with the candidate

The schema and five files below are present. The public inventory and its separate public verifier from the earlier distribution are absent. A profile named `production` makes no statement about deployment readiness.

| File                                                                                                           | Purpose                                          |
| -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| [`config/schema/effective-configuration.schema.json`](../../config/schema/effective-configuration.schema.json) | Shape and constraints of effective configuration |
| [`config/profiles/local.yaml`](../../config/profiles/local.yaml)                                               | Local evaluation defaults and requirements       |
| [`config/profiles/development.yaml`](../../config/profiles/development.yaml)                                   | Development profile                              |
| [`config/profiles/test.yaml`](../../config/profiles/test.yaml)                                                 | Test profile                                     |
| [`config/profiles/staging.yaml`](../../config/profiles/staging.yaml)                                           | Staging profile                                  |
| [`config/profiles/production.yaml`](../../config/profiles/production.yaml)                                     | Production profile definition                    |

To record the file identities for comparison, run the following in the source root. Compare against a separately authenticated inventory before relying on any digest.

```sh
sha256sum config/schema/effective-configuration.schema.json \
  config/profiles/local.yaml config/profiles/development.yaml \
  config/profiles/test.yaml config/profiles/staging.yaml \
  config/profiles/production.yaml
```

## Understand the trust boundaries

| Boundary                     | What it establishes                                                                  | What remains to be checked                                                    |
| ---------------------------- | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------- |
| Release acquisition          | The source/artifact and revision obtained by the operator                            | Its authenticity under the institution's release verification procedure       |
| Public source authentication | The schema and profiles match the verifier's pinned public inventory                 | Site configuration, signature and installation authority                      |
| Signed site document         | The site content is signed by the pinned installation issuer within its validity     | Correct deployment values and required bindings                               |
| Installation record          | The selected sources and initial trust are durably bound to an environment and scope | Generation staging and activation prerequisites                               |
| Staged generation            | The generation was accepted for staging                                              | Qualifications, consumers, units, secrets and other reported missing bindings |
| Effective generation         | The generation has completed its owning commit requirements                          | Actual service behavior and complete deployment acceptance                    |

### What the implementation checks

1. The [source authenticator](../../scripts/operations/installation-source-authentication.mjs) compares the exact schema and selected profile bytes with the release pins. It also checks the parsed profile.
2. For a fresh installation, the privileged [generation store](../../scripts/operations/installation-generation-store.mjs) function `installPublicOperationsEnvironment` takes the issuer pins, initial generation ID and source bytes for the selected scope. It constructs `PUBLIC_OPERATIONS_SOURCE_V1` evidence. The [database guard](../../services/control-api/src/configuration/operations/source-authentication-guards.mjs) checks those bytes, pins and parsed values again before storage. Repeating the same installation returns its existing digest.
3. The original delivery path still requires its own receipt and archive manifest. Missing or invalid private evidence never selects the public path. Retain the matching installer for any previous installation.
4. [Local onboarding](../../deploy/local/onboarding.md) separately requires two Platform operators to confirm the same intent.

## Supply institution-specific configuration

Leave the distributed schema and named profiles unchanged. Put deployment-specific values into the supported signed site configuration and its approved secret references. The named profile and schema constrain those values. They are not templates to edit in place until verification passes.

The signed site document binds the environment, generation and base generation, selected profile, site digest, schema/profile digests, declared content digest, issuer identity/epoch and signature validity. Use the installation issuer and custody procedure selected for that deployment. Do not reuse synthetic test signer material.

Use the [configuration validator](../../scripts/operations/installation-config-validation.mjs), [signature checks](../../scripts/operations/installation-config-signature.mjs) and [generation store](../../scripts/operations/installation-generation-store.mjs) for the selected deployment contract. Check that the signing issuer and key epoch remain valid in that environment. Store only approved secret references in configuration.

## Read staging and activation results

After staging, read the generation through its owning helper. Preserve the environment, participant/privacy scope, generation identity and signed bytes used in the original operation.

A `STAGED` generation can be source-authenticated while remaining ineffective. Inspect `missingBindings` for outstanding qualifications, secret bindings, consumer readiness and unit readiness. Resolve each through its owning workflow. Source authentication must not remove an unrelated blocker or manufacture readiness from a caller-provided status value.

Read back the same generation after reconnecting. Installation bytes and their digest must remain unchanged. A foreign scope or a different generation identifier must not authenticate against another installation's source binding.

Keep credentials and custody out of the readback shown to application users. Public diagnostic output should identify the failed boundary without disclosing installation bytes, signing material or secret references.

## Offline and controlled environments

Transfer the reviewed release tree and required evidence through an approved artifact process. Retain exact filenames and bytes, compare digests at the destination and use authorized dependency mirrors. Keep live data, operator credentials and signing keys out of the transfer.

## Diagnose source failures

| Symptom                                       | What to compare                                                                |
| --------------------------------------------- | ------------------------------------------------------------------------------ |
| File missing or digest differs                | Revision, filename, raw bytes, line endings and origin of the reference digest |
| Original receipt or manifest unavailable      | Selected installation format and the release owner’s custody record            |
| Site signature invalid                        | Issuer, epoch, validity, scope and signed bytes                                |
| Generation staged with missing bindings       | Required consumer, qualification, secret and unit readiness records            |
| Existing installation has a different history | Migration ledger and documented compatibility before any attempted upgrade     |

After reconnecting, read back the original installation and generation. Record authorization failures separately from source mismatches. Share only redacted identifiers through [support](../../SUPPORT.md).

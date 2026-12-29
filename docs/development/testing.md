# Verifying Tegaris

| Check                                                                    | What a passing result establishes                                      |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| [Local startup](../../deploy/local/README.md#check-startup)              | Initialization, migrations and health on that host                     |
| [Standalone onboarding](../../deploy/local/onboarding.md)                | Administrative approvals, enablement and membership                    |
| [Protected requests](integration.md)                                     | Decisions for the actual callers, roles, bindings and target exercised |
| [Historical recovery](../../tests/README.md)                             | Only the procedures, data and failure conditions exercised             |
| [Delivery qualification](../source-distribution.md#source-qualification) | Verification against separately authenticated original inputs          |

Record the revision, image IDs, configuration and results for each
[release](../releases/v0.10.0.md). Distinguish failed checks
from checks that did not run.

## Check the source tree

Run these commands from the repository root with Python 3, GNU Coreutils
and Docker Compose installed. They check the documentation, migration
history, generated files and Compose configuration without starting services.

```sh
python3 scripts/docs/check-docs.py
python3 scripts/migrations/history.py
sha256sum --strict --quiet -c generated/contract-tree.sha256
docker compose --env-file /dev/null -f compose.yaml config --quiet
docker compose --env-file /dev/null -f compose.yaml -f deploy/local/compose.ptv.yaml config --quiet
```

After [installing workspace dependencies](../../CONTRIBUTING.md#install-dependencies-and-check-a-change),
verify the [configuration sources](../operations/installation-source.md#verify-the-public-files)
and check the workspace types.

```sh
node --import tsx scripts/operations/installation-config.mjs --verify-public-sources
pnpm -r --workspace-concurrency=1 --if-present run check
```

For live database and service checks, follow the
[evaluation checklist](../evaluation/README.md). Full policy and native
trace checks require [additional datasets](../../policies/modules/README.md#private-trace-qualification).

## Test layers

| Layer                      | What it can establish                                                    | What it does not establish alone                     |
| -------------------------- | ------------------------------------------------------------------------ | ---------------------------------------------------- |
| Formatting, lint and types | Source consistency, static checks and selected interface compatibility   | Runtime authorization or persistence behavior        |
| Unit/component tests       | Local decisions, state transitions and component behavior                | Full identity, database and provider interaction     |
| Contract tests             | Request/response shapes and boundary validation                          | Correct deployment configuration                     |
| Database/integration tests | Behavior through actual persistence and service owners                   | A complete browser journey or external qualification |
| Browser tests              | Rendered tasks, interaction, session handling and accessibility checks   | Unexercised backend outcomes                         |
| Recovery/upgrade tests     | Retained-state behavior across specified transitions                     | Every failure or topology                            |
| Release qualification      | The named source/artifact under the recorded deployment and scenario set | Universal production readiness                       |

## Start with a reproducible failure

Describe the actor, organization, input, current state, expected result and forbidden effect. For a mutation, identify the intended durable result and how to read it back. Preserve the original failing case before applying the correction.

Use synthetic identities and data. Test each denial separately. A wrong role, foreign organization, expired credential and live revocation should each exercise the intended predicate. A test rejected for an earlier unrelated reason does not prove the later boundary.

## Focused checks

| Change             | First check                                                                  | Further evidence                                                                           |
| ------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Prose and examples | `python3 scripts/docs/check-docs.py` and local link inspection               | Follow commands in a clean environment and compare expected results                        |
| UI                 | [Admin Web checks](../../apps/admin-web/README.md)                           | Authenticated browser tasks and operation readback                                         |
| Interface          | [Generation and compatibility](README.md#generate-public-contracts)          | Verify separately against old and new clients                                              |
| Database           | [Offline package inspection](../../migrations/postgres/compact-v1/README.md) | Actual installation, exact repeat and rejection of incompatible inputs on isolated storage |
| Policy and Runtime | Compare signed version, target and active authority                          | Verify the application result and the absence of any forbidden effect                      |

The [contributor guide](../../CONTRIBUTING.md) lists the wider checks. Keep a missing dependency, unavailable fixture or blocked release check visible in the result.

## Verify activation and withdrawal

1. Record the synthetic identity, Participant, target, wallet or workload, exact binding, immutable version and block for a permitted read. Keep a second caller outside the permission.
2. Confirm the positive and negative results against that initial installation. Retain the relevant decision references.
3. Change one scope through the approved workflow. Check the original operation, target receipt and serving generation before attributing a decision to the change.
4. Repeat the request and an unaffected control. A different failure, such as an expired session, cannot establish that the withdrawal took effect.
5. Restore the approved scope, read back the new revision and verify the intended access again. If interrupted, reconcile the original mutation first. Do not use a reset as restoration evidence.

## Minimum behavioral matrix

| Change             | Include                                                                                                   |
| ------------------ | --------------------------------------------------------------------------------------------------------- |
| Access or identity | Authorized actor, wrong role, foreign organization, expiry, revocation and recovery                       |
| Policy lifecycle   | Selected version, stale/conflicting version, independent review, publication and target activation        |
| Disclosure         | Allowed fields, withheld fields, collections, errors, exports and events where applicable                 |
| Mutation/retry     | First success, exact replay, conflicting replay, lost response, durable readback and restart              |
| Decision inputs    | Valid, missing, stale, invalid-provenance and reorganized inputs where applicable                         |
| Persistence        | Clean initialization, populated upgrade and interrupted/resumed operation                                 |
| UI                 | Loading, empty, validation, denial, unavailable and stale-response states, keyboard and narrow-screen use |

## Numeric precision and signed bytes

Use the field types defined by the selected interface. Keep decimal-string identifiers, epochs and counters as strings throughout a test. For database serialization vectors, pass literal JSON text to PostgreSQL so that parsing it in JavaScript cannot round a large integer or discard its decimal scale.

Write the expected representation independently and compare both the returned text and its UTF-8 bytes. Include these boundary cases.

- SQL `NULL`, JSON `null`, booleans and empty strings.
- Integers around `2^53`, the `uint64` maximum, decimal scales, signed zero and exponents.
- Quotes, backslashes, control-character escapes, combining characters and non-BMP Unicode.
- Object-key ordering, duplicate-key normalization, array order and nested or empty containers.

Keep retained JSON values inside the database when comparing serializer versions. Passing them through a client JSON parser can change the values before the comparison. Order result rows by a stable source key with the correct type. A text-formatted ordinal sorts `10` before `2`.

For signed outputs, retain the original payload, signature and verification key. Check the actual producer's bytes with the intended consumer, including a tampered-signature denial. Record byte equivalence separately from current authorization, credential validity and the resulting business effect.

## Qualify governed RPC results

Check the HTTP status, JSON-RPC version, matching request ID, absence of conflicting result and error fields, and the decoded value. Verify the caller, policy, target, block and provider separately. A valid response for a different fixture cannot prove the intended permission. An expected denial must match the intended decision and disclose no protected data.

For a write, distinguish rejection before broadcast, an uncertain dispatch, an accepted hash and successful execution in a canonical block. Keep the existing request and hash for reconciliation. A denied disclosure of a receipt cannot establish whether a transaction mined.

Test an empty result according to its meaning. `null`, `[]` and `0x` are not automatically policy denials. A policy-filtered response still needs assertions for its permitted projection. A timeout or authentication failure must never count as proof of privacy enforcement.

### Provider fixtures and signed evidence

Use synthetic inputs for provider responses. Preserve the exact chain, block header, timestamp, hash, transaction and receipt relationships required by the consumer. A mocked provider can demonstrate parsing and an error path. Confirm any claim about a real chain against its canonical records. For signed profiles, preserve the exact bytes, trusted issuer and context. Never treat a local synthetic receipt as approval of a deployed release.

Check header field types, timestamp units, allowed extensions, block numbers and normalization of optional fields. A fixture with repeated hexadecimal bytes is a test vector. It cannot establish canonical membership, execution or finality.

For a chain reorganization, record the original anchor and which signed generation was invalidated. Verify invalidation before using a replacement generation. Check that a reconnect, replay or restart cannot restore positive eligibility to invalidated evidence. Include ambiguous observations, a shallow replacement and a deeper gap in separate scenarios. See the [Fact admission cases](../../tests/fixtures/facts/README.md) for related evidence checks.

### Temporary identities and workload rotation

Keep test credentials in isolated private storage. Use distinct Maker and Checker accounts, disposable identities and the correct organization. Prevent test material from entering source archives, public logs and reusable browser profiles.

Follow the [certificate lifecycle](../operations/certificates.md). Verify each stage of a replacement separately.

| Stage               | What to retain                                                   | Interruption to examine                                                           |
| ------------------- | ---------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Preparation         | Original credential, public key, successor, owner and validity   | Resume the same preparation after a lost response                                 |
| Issuer dispatch     | Original attempt and provider observation                        | Distinguish a rejected command from an unknown outcome                            |
| Proof of possession | Challenge, signer, generation and proof references               | Reject a new dispatch on expired evidence. Reconcile delayed results separately.  |
| Admission           | Exact candidate digest, scope, approvers and committed operation | Verify stale, conflicting and foreign-scope approvals cannot change the candidate |
| Delivery            | Live peer identity, publication and consumer adoption            | Demonstrate the successor is used before retiring the predecessor                 |

Record controlled rotation separately from natural expiry, restart recovery and signing trust replacement. Issuing a certificate alone cannot establish any of the other outcomes.

## Browser review

Use the actual application and authenticated workflow. Record the selected organization and actor before submitting a change. Verify dialogs, focus movement, error placement, long identifiers and stale-data removal after context changes.

A screenshot of a mock layout is design evidence, not acceptance of an authenticated journey. An API-only test cannot establish keyboard interaction or rendered reflow. Keep those evidence types distinct.

### Verify the rendered theme

Select each supported theme through the application's actual preference workflow and verify the rendered result before recording a theme check. Record the selected preference, effective theme and viewport with the screenshot or accessibility result. Browser color-scheme emulation alone does not prove that an application with an explicit theme changed its rendered palette. If the selected revision has no usable theme-selection path, report that gap rather than counting two scans of the same rendered theme as light and dark coverage.

Check text, status colors, disabled controls, errors, tables, dialogs and focus indicators in each effective theme. Include long labels and identifiers at a narrow viewport. Combine an accessibility scan with keyboard operation and visual inspection. An automated scan alone does not establish readable content or a usable task.

## Failure handling and reporting

Classify a failure as product behavior, test expectation, missing setup, resource admission, external dependency or observation failure before retrying. Restore an omitted test fixture instead of changing production code to satisfy an incomplete temporary checkout.

Retain first-failure logs privately. After possible durable effects, reconcile the same operation and environment. Do not reseed business outcomes to manufacture a pass.

In a pull request, state the exact revision, commands/scenarios, passing results, failures and unrun checks. Test counts can summarize execution, but explain the behaviors those tests cover. See the [validation plan](../evaluation/README.md) for release-level evidence.

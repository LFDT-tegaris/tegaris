# Contract interactions

The **Configuration → Interaction governance** workspace manages interaction analyses, signed observations, method grants, enforcement settings and compiled profiles. Application requests use the governed endpoint described in the [integration guide](../development/integration.md).

This guide follows the console's **Interaction action** choices. Use the [interface reference](../reference/interfaces.md) for authentication, version preconditions and operation records. Keep the documentation, schemas and deployed component on the same version.

## Direct and nested contract calls

Suppose a Reader needs to call `Counter.value()` and
`Gateway.peekInside()`. The second method calls `Middle.forwardRequest()`,
which calls `Leaf.getSecretData()`. The names illustrate a flow. Obtain
addresses, selectors and deployed code from the actual installation.

| Check               | Direct read                                        | Nested read                                                           |
| ------------------- | -------------------------------------------------- | --------------------------------------------------------------------- |
| Entry point         | Counter                                            | Gateway                                                               |
| RPC permission      | `eth_call`                                         | `eth_call`                                                            |
| Contract access     | Approved Counter method                            | Approved Gateway method                                               |
| Additional evidence | Current root policy and any required local profile | Installed interaction profile and matching grants for Middle and Leaf |

For interaction analysis, configure trust, trace support and enforcement
on the target. Use an authorized analysis workload. Inspect the trace for
unexpected callers, unresolved frames, target addresses and selectors before
approving grants. Review and activate the compiled profile for that target.

A missing Leaf grant can explain why Gateway fails while Counter succeeds.
Access to invoke Leaf directly is a separate decision. Test the same input
and canonical block when comparing read results.

For a write, check the submission permission, method limits, signer and
applicable downstream submission grants. Keep simulation separate from
broadcast. A returned hash identifies a submission. Confirm mining and
execution status from the receipt.

For the Gateway example, register all three deployments and their exact method revisions. Give the analysis workload access to the entry method. A user’s Reader assignment cannot authorize an independent workload. For an allowed nested read, review the observed Gateway → Middle and Middle → Leaf calls. Match the grants to the same intended role and interaction surface.

## Prepare the workspace

Check these prerequisites before creating a request.

- The intended Participant and privacy domain, with permission to inspect the required records.
- The registered contract, ABI and method policy, including the exact selector and current revision.
- The runtime target, runtime binding and current generation digest.
- The admitted workload whose interaction is being analysed.
- The independent reviewer and authentication required for the selected action.
- Access to the deployment's trusted analysis target when a signed observation is needed.

Use current authorized readback for these values. A resource reference, workload reference, transaction hash and generation digest are different inputs. Preserve their representations. Revisions are decimal strings and digests use the format specified by the selected schema.

### Verify settings before analysis

Check that the target trusts the analysis signer and can verify the compiled profile. The provider needs the trace capability required by the settings. Check the actual installed settings with the target configuration, including the approved network and genesis. Resolve mismatches before analysing an interaction. A staged settings record alone cannot enable tracing. Inspect the [settings contract](../../services/control-api/src/configuration/cigl/settings-contract.ts) for the allowed fields. For a single network keep the scope at `CHAIN` and confirm the chain ID, network ID and genesis digest. Check `HYBRID_STRICT`, the applicable enforcement surfaces and the chosen trace provider against actual target support. Keep the scope narrow if an identifier fails validation.

Choose **Publish interaction settings**. Prepare the settings definition from the approved deployment configuration and review each group.

- Schema version `1.0` and either an all-chains scope or an exact chain/network/genesis scope.
- Mode, enforcement surfaces and fail-closed/state-override behavior.
- Trace provider, depth/frame/response limits and timeout.
- Readiness scope and schema fallback behavior.
- Precompile and system-contract allowlists.
- Post-mine checking and divergence behavior.

The trace-limit fields use these bounds.

| Field              | Accepted range           |
| ------------------ | ------------------------ |
| `maxDepth`         | 1–128 frames of depth    |
| `maxFrames`        | 1–2,048 total frames     |
| `maxResponseBytes` | 100,000–20,000,000 bytes |
| `timeoutMs`        | 500–30,000 milliseconds  |

The shared validator checks supported combinations. A definition passing JSON parsing does not establish that its enforcement settings are supported or ready. Retain the returned artifact digest and read back the settings record. It reports `STAGED` with `runtimePermission: NONE`. Target activation has a separate outcome.

## Follow the request sequence

| Interaction action           | Main inputs                                                                             | Result to inspect                              |
| ---------------------------- | --------------------------------------------------------------------------------------- | ---------------------------------------------- |
| Create interaction analysis  | Analysis definition                                                                     | Analysis reference, revision, state and expiry |
| Record signed observation    | Analysis reference, revision `1`, signed receipt                                        | Verified observation and revision `2`          |
| Review interaction actions   | Analysis reference, revision `2`, action review definition                              | Review record and profile compilation state    |
| Create method grant          | Grant definition and current binding/method revisions                                   | Grant reference, revision and status           |
| Change method grant status   | Grant reference, revision, requested status and any required verified dependency bundle | Current grant status and dependent authority   |
| Publish interaction settings | Settings definition                                                                     | Published settings artifact and staged record  |
| Activate compiled profiles   | Runtime target, current revision/generation/epoch and exact profile selections          | Actual runtime target state after activation   |

For each request, enter a specific **Reason**, select **Review request**, and inspect the returned candidate before using the approval and execution controls offered for that action. A successful review does not establish that the change has been executed. Retain the original approval and operation references.

Follow the analysis through compilation and activation.

```mermaid
flowchart LR
  A[Create analysis] --> O[Record signed observation]
  O --> R[Review actions]
  R --> C[Inspect compilation result]
  C --> P[Select compiled profiles]
  P --> X[Activate and read target state]
```

Grant and settings changes have their own review and publication steps. Check their current records alongside the analysis and profile. Success in one workflow does not establish completion of the others.

## 1. Create an interaction analysis

Choose **Create interaction analysis**. Select **Runtime target**, **Workload**, **Contract deployment** and **Method policy**. Confirm the target generation and both revisions. Under **Analysis input** choose the evidence that corresponds to the entry method.

| Input              | Supply                 | Verify                                                                                                                                |
| ------------------ | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Read call intent   | **Read intent digest** | Use the digest computed for the exact call and approved block context. Preserve the original inputs privately for the trusted target. |
| Signed transaction | **Transaction hash**   | Match the signed bytes used for analysis. A hash alone does not establish broadcast or mining.                                        |

Choose **Analysis validity (seconds)** and use **Advanced analysis definition** to inspect the complete request. Resource and workload references are URNs. Keep revisions as decimal strings to preserve their precision. Review the intended definition before requesting approval.

### Read analysis example

These synthetic values illustrate the structure only. The service takes a call intent digest in place of a transaction hash for a read. Do not send both fields.

```json
{
  "targetRuntimeId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004001",
  "expectedGenerationDigest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
  "runtimeBindingId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004002",
  "contractMethodPolicyId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004003",
  "expectedRuntimeBindingRevision": "3",
  "expectedMethodRevision": "2",
  "workloadId": "urn:openpc:workload:018f0000-0000-7000-8000-000000004004",
  "expiresInSeconds": 300,
  "schemaVersion": "2.0",
  "executionKind": "ETH_CALL",
  "executionContextVersion": "1.0",
  "callIntentDigest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
}
```

### Transaction analysis example

This example illustrates the field formats. Its references, revisions, hashes and digests are synthetic. Obtain replacements from the intended authorized records before preparing a request.

```json
{
  "targetRuntimeId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004001",
  "expectedGenerationDigest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
  "runtimeBindingId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004002",
  "contractMethodPolicyId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004003",
  "expectedRuntimeBindingRevision": "3",
  "expectedMethodRevision": "2",
  "workloadId": "urn:openpc:workload:018f0000-0000-7000-8000-000000004004",
  "transactionHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
  "expiresInSeconds": 300
}
```

| Field group                   | What to verify                                                                                                     |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Runtime target and generation | The intended target and its current generation digest                                                              |
| Binding and method            | The registered binding and method policy, with their current revisions                                             |
| Workload                      | The admitted workload for this interaction, using its workload URN                                                 |
| Transaction hash              | The exact transaction identified by the analysis request                                                           |
| Lifetime                      | An integer from 30 through 900 seconds. Use the returned `expiresAt` when deciding whether the job is still usable |

Read and retain the returned analysis reference and revision. An analysis begins at revision `1`. Its response reports `runtimePermission: NONE`. Creating the analysis does not grant execution permission.

## 2. Record the signed observation

Obtain the signed analysis receipt from the trusted target through the deployment's analysis integration. Select **Record signed observation** and supply the original analysis reference, expected revision `1` and exact receipt bytes in the required `0x` hexadecimal representation.

The receipt is checked against the target trust configuration and the original job bindings, including the transaction or read intent, workload, runtime binding, method, generation and validity window. Displayed analysis JSON cannot replace the signed receipt or supply a new trust key.

Read the resulting observation. A verified observation advances the analysis to revision `2` and state `OBSERVED`. The observation remains evidence about the analysed interaction. Its authority is `OBSERVATION_ONLY`.

## 3. Review the observed actions

Choose **Review interaction actions**, using the analysis reference and expected revision `2`. Build the action review definition from the verified observation.

| Field                    | Required representation                                                                         |
| ------------------------ | ----------------------------------------------------------------------------------------------- |
| `analysisDigest`         | The returned analysis digest, including its `sha256:` prefix                                    |
| `actions`                | The complete observed interaction set, with one entry per interaction and at most 2,048 entries |
| `actions[].actionDigest` | The exact observed action digest                                                                |
| `actions[].maximumValue` | Exactly 32 byte values, each an integer from 0 through 255                                      |
| `program`                | A supported program object, or `null`, as required by the intended review                       |

The review must cover every observed interaction exactly once, without duplicate action digests. An analysis with unresolved interactions cannot be accepted for review. Resolve the registration or policy prerequisites through the supported workflow and investigate the original job's outcome before preparing another analysis.

Use each observed call's accepted value encoding. A decimal JSON number or an arbitrary textual amount does not satisfy the 32-byte field. Static calls require a zero value bound. The compiler validates program instructions and fields. Schema parsing alone does not establish that a program is valid for the observed sources.

After approval and execution, inspect the review and compilation record. The reviewed analysis advances to revision `3`. Compilation can report `REQUIRED`, `PENDING`, `RUNNING`, `COMPILED` or `FAILED`. Read the permitted diagnostic when compilation fails. Profile readback reports `runtimePermission: NONE`. Confirm activation separately on the runtime target.

## 4. Create or change a method grant

Choose **Create method grant**. Verify the deployment and method policy, then confirm **Subject type**, the corresponding subject, **Interaction surface** and **Effect**. For the Gateway read, check the Middle and Leaf grants separately. For a signed nested write, review the downstream `RAW_SUBMISSION` grant. Do not broaden the subject to every authenticated user to resolve a missing role.

Use **Advanced grant definition** to compare the draft with the selected binding and lowercase selector. The following denial illustrates the fields only. It does not describe the Reader in the example above.

### Method grant definition

The following example proposes a deny rule for a synthetic workload and selector.

```json
{
  "runtimeBindingId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004002",
  "selector": "0x11223344",
  "subject": {
    "kind": "WORKLOAD",
    "id": "urn:openpc:workload:018f0000-0000-7000-8000-000000004004"
  },
  "surface": "ETH_CALL",
  "effect": "DENY"
}
```

Subject kinds have distinct identifier formats.

| Subject kind                   | Identifier                           |
| ------------------------------ | ------------------------------------ |
| `ROLE`                         | Role URN                             |
| `WORKLOAD`                     | Workload URN                         |
| `USER`, `GROUP`, `PARTICIPANT` | UUID in the selected schema's format |
| `ANY_AUTHENTICATED`            | No `id` field                        |

The surface is one of `ETH_CALL`, `ETH_ESTIMATE_GAS`, `PREPARE_WRITE`, `RAW_SUBMISSION`, `DEPLOYMENT_CONSTRUCTOR` or `RUNTIME_WRITE_TRACE`. Select the surface that the reviewed rule is intended to govern. The effect is `ALLOW` or `DENY`.

A newly created shared grant starts `DISABLED`. To change it, select **Change method grant status**, use its current reference and revision, and request `ACTIVE` or `DISABLED`. Activation can require a verified dependency bundle. A disabling request must not import a dependency bundle.

Read the returned status and dependent authority. Grant responses report `runtimePermission: NONE_WITHOUT_CURRENT_PROFILE`. An active grant therefore needs the current profile and other runtime authority required by the consuming request. Disabling a source grant invalidates dependent runtime authority.

## 5. Select and activate compiled profiles

Choose **Activate compiled profiles** after inspecting the compilation result and current target sources. Enter the runtime target reference, current target revision, expected generation digest and Participant epoch.

### Compiled profile selections

The **Compiled profile selections** field is an array with 1 through 64 entries, ordered by `profileId` with no duplicates. Each entry pins the profile revision and all three digests shown here.

```json
[
  {
    "profileId": "urn:openpc:resource:018f0000-0000-7000-8000-000000004005",
    "profileRevision": "1",
    "profileDigest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "compilationArtifactDigest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    "grantSourcesDigest": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
  }
]
```

Use the actual compiled profile and current publication-source readback. Profile compilation and its source pins do not establish that the target has been activated. If a required current source is unavailable or has changed, resolve that result before requesting activation.

For a policy renewal, the optional **Approved policy renewal** field identifies its approved activation occurrence, expected revision and policy generation digest. Use the record from the [policy activation renewal workflow](README.md#8-publish-and-verify-activation). Preserve the original release approval as historical evidence.

After the required approval and execution, read the actual runtime target state. Check the installed generation and selected profile records before testing an application request through the governed endpoint.

For a configuration transition, verify the expected configuration digest against the current installation and the new input ID and digest against the approved successor. Check any write budget provider and read block authority that the transition carries. Retain the required selections for other methods on the same target. Re-read target state after completion before using the profile.

## 6. Investigate an uncertain result

Open **Saved interaction request** in the originating browser when available. Check the original approval, operation and execution outcome before continuing the same request. Keep the original request key, target and revision. If a digest differs or the original request has closed, resolve its state with the responsible service before creating a new request.

Keep the original signed receipt and returned digests when investigating a stale revision, expired analysis, unavailable source or ambiguous write. Obtain current authorized readback before deciding whether a supported continuation is available. Follow [troubleshooting](troubleshooting.md) for a reproducible report.

## Schema references

Use the contracts below to validate field formats. Review authorization, source revisions and installation separately.

- [Analysis, observation and action review fields](../../services/control-api/src/configuration/cigl/analysis-contract.ts).
- [Method grant fields](../../services/control-api/src/configuration/cigl/grant-contract.ts).
- [Settings fields](../../services/control-api/src/configuration/cigl/settings-contract.ts).
- [Compiled profile selection and activation fields](../../services/control-api/src/configuration/cigl/activation-contract.ts).
- [Profile compilation readback](../../services/control-api/src/configuration/cigl/profile-contract.ts).

For application identity, transport and request handling, continue with the [integration guide](../development/integration.md). For proposed changes to these contracts, use the [proposal guide](../development/proposals.md) and [testing guide](../development/testing.md).

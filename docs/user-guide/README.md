# Console guide

The console supports administration, independent review and investigation of governed application access. This guide follows a complete example workflow using synthetic organizations and contracts. Available actions depend on your identity, organization context, authority and the selected release.

## Before you begin

Confirm the environment URL, source/release revision and intended organization. Obtain your own account through the approved channel. Do not share one account between requester and reviewer.

Prepare a synthetic contract, its ABI, the intended network/runtime binding and a narrowly defined operation. Decide which actor should be allowed and which should be denied. If your evaluation uses real institutional infrastructure, agree its scope and access arrangements with its operator before connecting it.

For a new installation, complete [standalone onboarding](../../deploy/local/onboarding.md) in order. Use separate browser profiles for the Maker, Checker and member. If an installation already exists, start by identifying its active records.

## Find the right workspace

Platform operators and Participant administrators can both see **Contracts**. The Platform catalogue controls availability to organizations. A Participant works with its own bindings and policies.

| Task                          | Where to start                                                                 | What to check                                                      |
| ----------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Identify the active login     | Workspace → Session and context                                                | Identity, organization, verification and expiry                    |
| Register or replace a passkey | Administration → My authenticators                                             | Account, current authenticator and review requirements             |
| Maintain a member             | Invitations, Users and principals, Groups or Directory                         | Invitation status and active principal                             |
| Check effective access        | Roles, Permission assignments, Participant permission bounds and Access review | Scope, source, validity and revocation                             |
| Admit an application          | Workload certificates and Workload reviews                                     | Workload principal, credential and renewal                         |
| Create an organization        | Participants → Creation requests and Approvals                                 | Both initial admins and the chosen privacy domain                  |
| Check Platform permissions    | Authority → Administration policy                                              | Effective Foundation permissions and independent approvers         |
| Check installed resources     | Configuration → Modules, Contracts, RPC providers and Runtime targets          | Versions, bindings, provider qualification and target state        |
| Configure downstream calls    | Configuration → [Interaction governance](contract-interactions.md)             | Analysis, grants and selected profiles                             |
| Author and release            | Policies → Policy sets, Policy versions, Event policies and Policy lifecycle   | Immutable source, simulation, approval, publication and activation |
| Investigate an incident       | Operations → Evidence audit, Incidents and Recovery                            | Original references and authorized diagnostics                     |

## 1. Sign in and select context

1. Open the console's sign-in page and follow the configured identity-provider flow.
2. Complete authenticator registration or authentication when prompted.
3. Select the organization you intend to administer.
4. Confirm the selected context before opening records or starting a mutation.

A successful identity-provider login does not automatically grant every administrative action. Membership, role, current grants, step-up requirements and resource scope are evaluated separately.

If the expected organization or action is unavailable, inspect your effective access with an authorized administrator. Do not borrow another person's session or change identifiers in a request to obtain access.

### Account security and working context

Register your own authenticator when prompted during enrollment. For later step-up requests, use the existing authenticator with the same browser origin. Check the displayed identity and the requested operation before confirming. Never approve on someone else’s behalf.

A stale session can prevent a reviewer from opening a request. Confirm the active account and context first. Keep the original browser profile and tab when completing a pending change. Sign in again when required, then check the original operation. A fresh login cannot extend an approval window or an application credential.

## 2. Inspect existing configuration

Use the relevant directory to look for an existing organization, workload, contract or policy before creating another. Inspect the record's identity, state, revision and scope, rather than relying on its display name alone.

Search and filters help locate records you may access. An empty result does not establish that no record exists globally. Reset a filter deliberately if you need a broader authorized view. Do not present that broader view as the original filtered result.

Compare three kinds of identifiers. A human has a login, an Identity subject and a principal in the Participant. A contract has an ABI, a logical asset and a deployment binding. A policy has a set, an immutable version and a target activation. Copy the identifier requested by the form from the matching record. A display name or a similar-looking identifier can refer to a different object.

## 3. Prepare identities and grants

For an application workload, verify its organization membership, credential binding, wallet association where applicable and the authority required for the intended operation. Credential registration and permission grants have separate lifecycles.

Before submitting an access change, review the actor, resource, operation, validity period and any delegation limits. Use a second test actor to verify that the new grant does not broaden another actor's access.

Changes that require approval or stronger authentication must complete that workflow. A form being editable does not mean the change is already authorized.

### Check the authority boundaries

1. In Platform **Participants**, inspect the intended Participant and its authority ceiling. Check allowed resources, capabilities, risk classes, validity and the signing authority. If a change is needed, have the independent reviewer confirm exactly what the change adds or removes.
2. Check the authority envelope for that Participant. For a proposed envelope, the Maker identifies the purpose, resources and time bounds. The Checker verifies the scope against the ceiling. Read back the draft after creation. Follow submission, review and activation for that exact revision before relying on it.
3. In the Participant context, inspect **Participant permission bounds** and **Access review**. Trace each permission back to an active assignment or delegation. Check that its issuing authority still covers the proposed operation. A Viewer assignment, for example, cannot supply a Writer permission.
4. If a workflow reserves a reference in advance, retain both the resource reference and the operation used to reserve it. Check whether it has already been consumed before trying a replacement.

For an access reduction, compare the proposed and current scopes. Removing Gateway from a Writer assignment should leave any intended Counter permission in scope. Verify unaffected resources after the change. A broader role can mask the result of withdrawing a narrower assignment.

## Confirm modules and application readiness

Before authoring a policy, use [module setup and activation](../operations/modules.md) to confirm that the required releases and their dependency closure are active in the intended privacy workspace. A registered release still needs installation and activation. Keep the release manifest and configuration identities with the application's setup record.

| Observation                                   | Next step                                                                                                                                 |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Missing enabled module bindings               | Check registration, installation, activation and current configuration in this workspace with the module operator.                        |
| No selectable workload                        | Check the workload principal and its current runtime credential with the identity owner. Signing in again does not renew that credential. |
| A workload is selectable but access is denied | Inspect its role assignment, envelope, capability and scope through the supported access workflows.                                       |
| A protected read is unavailable               | Check the selected workspace and any required authenticator verification. Preserve the safe error. Unavailable is not an empty result.    |

Use the [integration guide](../development/integration.md) for workload requests and the [troubleshooting guide](troubleshooting.md) for access failures. Continue only after the required configuration is confirmed through its authoritative readback.

## 4. Register a contract and ABI

### Platform catalogue

Check the [catalogue actions](../../packages/security-kernel/src/platform-contract-catalogue-operations.ts) before starting. The Platform context by itself supplies no catalogue access. The active administration policy must authorize the required ABI, logical asset and runtime binding operations. Check read permissions for those resources and operation status as well. Resolve missing rights through the approved administration policy workflow.

1. The Maker compares the ABI with the deployed code, imports the ABI and records its reference and digest. Confirm the exact overloaded function signatures, argument types and event definitions.
2. Create or identify the logical asset and register its deployed version. Compare the network, chain, address, ABI and code evidence with the intended deployment. Check version availability.
3. Allocate the required selectors to the intended Participant and domain. For a change, read the existing allocation first and compare all retained methods. Confirm each required approval, execution and resulting revision.
4. In the Participant **Contracts** list, open the projected deployment and inspect the effective binding, method selectors and revisions. Stop if the address, scope or ABI differs. Allocation makes a resource available for policy authoring. The member still needs permission.

### Give a member access

For example, suppose Alice needs to read `Counter.value()`. Check her active membership and bind her own wallet for the intended chain. In **Roles**, select a Reader role covering `CALL_RESULT_DISCLOSURE`. In **Permission assignments**, scope the assignment to Alice and the Counter resource. Have the Checker verify both the assignment and the wallet binding in their respective reviews. Confirm active records before configuring the method.

### Review method argument restrictions

Argument rules restrict the values a method may accept. Check the runtime binding, ABI, canonical function signature, input position, operand type and allowed values together. For example, an address rule for `balanceOf(address)` can limit the account whose balance may be read.

An independent checker should review the exact proposed rule version before the maker completes its creation. Proposal and approval alone do not activate the method. Keep the created rule reference with the method policy and confirm the selected policy version and runtime activation separately. The [contract administration reference](../reference/interfaces.md#contract-administration-and-review) explains the fields and review sequence for developers integrating this flow.

## 5. Define a policy

Register the provider and check chain identity, capabilities and the target’s required inputs. For nested calls, prepare the [interaction settings and trust](contract-interactions.md) before installing the initial configuration. Confirm qualification against the installed configuration.

For the Reader, allow `eth_call` for the actual role ID and configure the READ policy for the bound `value()` selector. Check the referenced rule digest and method revision. For a Writer, check the submission RPC, WRITE method, signing wallet and transaction limits separately. For a private transaction, check the configured disclosure methods and viewer permissions. Event visibility has its own rules.

Open **Policy sets**, select the set and author a version. Inspect the complete source, including module bindings and method references. When changing one rule on a shared target, compare the effective READ, WRITE, interaction, transaction visibility and Event rules with the predecessor. The authoring form does not automatically merge omitted rules. Once created, retain the immutable version reference. If the result is unclear, inspect the original version and request before using another version number.

## 6. Simulate both permitted and rejected cases

Prepare a small scenario set before running simulation.

| Scenario                                 | What to observe                                   |
| ---------------------------------------- | ------------------------------------------------- |
| Intended actor and permitted input       | The expected decision and authorized output       |
| Same actor with an out-of-scope argument | A rejection without the protected effect          |
| Actor from another organization          | Isolation of both action and disclosure           |
| Missing or stale required input          | A constrained, truthful unavailable/denied result |
| Changed resource or policy version       | No silent reuse of an earlier decision            |

Use the simulation appropriate to the selected version and input. For a method, verify the caller, chain, target, selector, calldata, value and expected disclosure. Keep the simulation result tied to that version. For Event and transaction visibility, check both the permitted audience and an unrelated subject. Record any scenario the simulator cannot express for separate application verification. A successful simulation has no effect on a live target.

## 7. Submit and review the exact version

Use **Policy lifecycle** to locate the intended work. The Maker checks the preview and submits the proposal. Use the independent Checker’s principal from an authorized record.

The requester submits the intended change for review. The reviewer signs in independently and checks the proposal against the following criteria.

- The problem and requested scope.
- The selected policy version and affected identities/resources.
- Allowed and denied simulation results.
- Changes to disclosure or authority.
- Compatibility, recovery and expiry implications.

The reviewer must complete any required authentication and possess the relevant authority. If the request has expired, changed or become stale, use the supported workflow to resolve it. Do not treat an earlier approval as approval of a later version.

## 8. Publish and verify activation

Publish the approved selection through the release workflow. Retain the release and operation references, then inspect the intended runtime target's activation state.

For a new release, check creation and independent publication, then the activation occurrence for the intended target and the approval for that occurrence. Compare the receipt, target generation and installed policy digest. Check the serving authority and wallet lease separately before telling Alice she can use the endpoint.

For a renewal of the same policy, open the activation record and choose **Review activation renewal** when available. Check the current predecessor, authority and simulation. Use **Review activation recovery** for eligible interrupted work. Resolve the original operation before creating another request.

| State or observation       | What it establishes                                    |
| -------------------------- | ------------------------------------------------------ |
| Draft saved                | A proposed configuration exists                        |
| Simulation returned        | The selected simulation produced an outcome            |
| Review approved            | The selected review requirements were satisfied        |
| Publication accepted       | A publication operation was admitted                   |
| Target activation observed | The named target reports the selected activation state |
| Governed request verified  | The tested request behaved as observed at that target  |

These descriptions are conceptual. Use the actual record's contract for its state enum. If activation is incomplete or unavailable, investigate it before attributing requests to the new policy.

## 9. Investigate activity and uncertain outcomes

Start with the original operation, request or transaction reference. Inspect the selected organization, policy version, target and relevant inputs. Distinguish the state of the administrative operation from the state of the downstream transaction.

For a timed-out write, read the original outcome before retrying. A new request or idempotency key can represent a second business intent. Do not create another operation just to discover whether the first completed.

Evidence and exports remain subject to authorization and disclosure rules. Review screenshots and exported records for sensitive information before sharing them.

## 10. Review evidence retention and preservation

Open **Evidence audit** and select the retention or preservation task. Check the data class and scope before entering a duration or selecting an affected record. Retention, preservation holds and deletion have separate workflows and approvals.

Match the intended operation to a deletion mode allowed by the current retention policy.

| Intended operation    | Contract value      |
| --------------------- | ------------------- |
| Delete record         | `ROW_DELETE`        |
| Delete projection     | `PROJECTION_DELETE` |
| Identifier aliasing   | `IDENTIFIER_ALIAS`  |
| Cryptographic erasure | `CRYPTO_SHRED`      |

The service validates the combination of data class, deletion mode and current policy. Selecting a mode or approving a policy does not establish that a particular object has been deleted. Inspect the original deletion operation and its signed result to confirm its outcome.

For a retention policy, review the retention period, local grace period and required durable sink acknowledgements. Duration fields identify their units in their labels. Preserve those units when copying a policy from an integration. **Require independent deletion approval** records whether that policy requires a separate checker. **Not required by this policy** does not waive other applicable approval, authentication or authorization checks.

For a preservation hold, choose **Legal**, **Regulatory** or **Incident**, then select the matching scope. An entire privacy domain, a sequence range, an exact digest, a projection, a Fact type and key, a block range and a generation target different sets of records. Review the fields for the selected scope and any open-ended upper bound before submitting. A Participant-wide hold uses its separate task and requires the corresponding authority in the Participant root context.

Read back the exact approved hold or policy version after completion. Releasing a hold does not delete evidence or remove another active hold. If the result is uncertain, reconcile the original operation before submitting a replacement.

## Read governed data and events

Confirm the identity, network and active profile before requesting data. For transaction details and receipts, use the same transaction hash and verify each method separately. The submission audience and the viewer’s current permissions both matter.

For historical logs, record the filter, canonical block range, allowed addresses and topics. Compare event signatures and returned fields against the ABI. An empty result can mean no matches. Use a known synthetic occurrence and compare an authorized caller with one outside the scope. For live notifications, confirm the subscription response, the messages actually received and the unsubscribe acknowledgement. See the [Event reader guide](../../scripts/operations/event-reader/README.md).

If a read is interrupted, preserve its request reference and last confirmed range. Check authorization, freshness and chain continuity before resuming. Do not assume a reconnect delivered missed notifications. Reconcile historical results against the confirmed range and handle duplicates.

## Keyboard and session checks

During an evaluation, complete the main journey with the keyboard. Reach controls, inspect focus, open dialogs, resolve validation errors and return from details to the directory. Check narrow-screen layout, long identifiers, empty lists and failed requests.

After changing organization or ending a session, verify that stale records and pending actions are cleared. Sign out when finished. Follow [troubleshooting](troubleshooting.md) for unexpected behavior and [SUPPORT.md](../../SUPPORT.md) for a useful report.

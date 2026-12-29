# Demo guide

Explore how Tegaris Application Layer Privacy controls access to shared contract data. The institutional payments scenario follows two fictional organizations, Bank Alpha and Bank Beta, through settlement workflows, payment records and application requests.

All organizations, accounts, instructions and amounts in this guide are synthetic. Amounts are expressed in test units. They do not represent funds or settlement obligations.

## Explore the example offline

Download the [sample data](examples/demo-data.json) and compare the organizations, wallet aliases, workflows and payments. Pick a payment identifier and work out which caller should see it before opening a console.

The original Tegaris guide links to an [interactive demonstration](https://sandbox.tegaris.io/demo/). Its availability, version and data are independent of this candidate. If the operator offers these scenarios, select one, inspect its request, choose **Run request** and compare the response with the expected result below. Use only the supplied inputs. Never enter local credentials or wallet keys on that site.

| Example                       | Expected result | What it demonstrates                                              |
| ----------------------------- | --------------- | ----------------------------------------------------------------- |
| Payment details               | Allowed         | Read a synthetic payment between Bank Alpha and Bank Beta.        |
| Settlement workflow           | Allowed         | Read the configured settlement workflow.                          |
| Restricted reference          | Allowed         | Read a reference value covered by the application's permission.   |
| Unapproved method             | Denied          | A contract binding does not authorize every method.               |
| Unassigned contract           | Denied          | Permission for one contract does not authorize another.           |
| Missing application assertion | Rejected        | A request must supply the required application identity evidence. |

These six examples demonstrate permitted reads, method and contract restrictions, and rejection of missing identity evidence. They do not demonstrate field redaction, debtor-role enforcement or downstream contract isolation. The reference scenarios below describe separate console walkthroughs.

## Reference console scenarios

| Walkthrough             | What to examine                                                     | Expected boundary                                                                                                       |
| ----------------------- | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Contract library        | Registered contracts, imported methods and network bindings         | A contract definition identifies the interface. An active permission determines who can use it.                         |
| Selective disclosure    | A workflow's name and restricted reference field                    | The configured response exposes only the fields permitted for the application.                                          |
| Payment records         | A payment between Bank Alpha and Bank Beta                          | Access depends on the caller and the policy for that record.                                                            |
| Role-based instructions | An instruction that requires the debtor role                        | An admitted debtor can read the instruction. An unrelated caller is denied.                                             |
| Contract interactions   | A gateway calling a processing service and restricted data contract | Access to the entry method does not imply unrestricted access to every downstream method.                               |
| Decision evidence       | The result of a permitted request and a denied request              | The decision identifies the request and its outcome without exposing protected response data to an unauthorized caller. |

These are design examples for a prepared workspace. The [evaluation plan](evaluation/README.md) explains how to record any unavailable feature. A method grant alone cannot establish that a restricted field has been removed.

## Inspect a local installation

Use the [setup guide](getting-started.md) on a dedicated host with empty
storage. Open Admin Web at the address printed by the local installer.
Check that the page loads and that session discovery responds. A new
installation has no enrolled Participant.

To continue, follow [operator onboarding](../deploy/local/onboarding.md).
Keep the Maker and Checker in separate browser profiles. Record the
installation identifier privately. After preparing the module catalog,
verify its contents before requesting activation.

A successful startup alone does not authorize a wallet. For a protected
request, use the [integration guide](development/integration.md) with
a dedicated development chain and synthetic accounts.

## Invited console access

For a separately invited walkthrough, ask the operator which identity, organization and deployment to use.

1. Sign in with the supplied demo account.
2. Confirm the account and organization on the account menu before opening a scenario.
3. If verification is requested, use the authenticator registered for that account. Register an authenticator only when the invitation explicitly describes first-time enrollment.
4. Open the prepared contract and policy records. Use existing records for the introductory walkthrough. Creating another policy or approval is unnecessary for inspecting them.
5. Use only the synthetic inputs provided for the selected scenario.

An invited console user's access should be approved before the session and limited to the selected demonstration. Routine application reads can use a bounded grant that does not require a person to approve each call. Administrative changes and writes follow the configured review and authentication requirements.

For a local workspace, follow [getting started](getting-started.md), then use the [console guide](user-guide/README.md). Local setup prepares the services. It does not import the reference dataset automatically.

## Reference dataset

The [sample data](examples/demo-data.json) gives each participant the same names and amounts for repeated walkthroughs.

- Two fictional organizations and three wallet aliases, including an unrelated caller for denial checks.
- Three settlement workflows with synthetic restricted references.
- Twelve payment records, including four to complete after creation.
- Three payment instructions requiring the debtor role.

Wallet aliases are labels to resolve to wallets created for the demonstration. They are not addresses or credentials. Contract addresses, transaction hashes, timestamps and deployment identifiers must come from the actual test network.

The demonstration operator supplies the contract fixtures and matching ABIs listed below. They are separate from the sample JSON and are not installed by the local setup command. Obtain those fixtures before attempting to reproduce this scenario on another network.

| Display name              | Contract interface  | Main example                           |
| ------------------------- | ------------------- | -------------------------------------- |
| Settlement Workflows      | `WorkflowData`      | `getWorkflowDetails(101)`              |
| Payment Register          | `PaymentRegistry`   | `getPaymentInfo("PAY-DEMO-1001")`      |
| Payment Instructions      | `PaymentInfo`       | `viewPayment("INSTRUCTION-DEMO-1001")` |
| Application Gateway       | `PublicGateway`     | `peekInside()`                         |
| Processing Service        | `InternalLogic`     | `forwardRequest()`                     |
| Restricted Reference Data | `SensitiveContract` | `getSecretData()`                      |

These contracts are demonstration fixtures. Their Solidity visibility modifiers do not provide blockchain confidentiality. Tegaris governs access through its configured application endpoint. Direct node access is a separate boundary. See the [privacy model](security/privacy-model.md).

## Follow a request

Start with a prepared read policy and the application identity assigned to it. Inspect the contract address, method, organization and permitted result fields before submitting the request.

Run the permitted input first. Confirm both the returned value and the recorded decision. Then change one policy-relevant input, such as the caller or contract address, to the supplied denial case. Confirm that the request is denied and that no protected result is returned. Keep the request identifiers so that the two decisions can be compared in the available evidence.

For selective disclosure, inspect the decoded result. The restricted field must be absent or transformed exactly as the configured policy specifies. For role-based instructions, compare the admitted debtor with the unrelated caller against the same instruction.

If the workspace uses a controlled response provider, its results demonstrate the configured policy boundary. Only a walkthrough connected to a test blockchain can establish that a transaction was submitted and included on that chain. The operator should identify which provider the session uses.

## Review a change

A guided change uses separate maker and reviewer accounts. The maker prepares the intended policy or operation. The reviewer checks its scope and approves it. The maker completes execution. Inspect the resulting resource and operation status after execution. An approval is not itself an executed change.

Use separate browser profiles for the two accounts. Keep the originating session open until its operation has completed. If the result is uncertain, inspect the existing request before retrying. See [troubleshooting](user-guide/troubleshooting.md).

## Prepare a hosted session

Operators should use the [hosting guide](development/hosted-demo.md) to configure the origin, identity provider, resource limits and credential lifetimes. Prepare the accounts and contracts before sharing access.

1. Import the intended contract interfaces and bind them to the actual test deployments.
2. Resolve the sample wallet aliases and populate records through the supported contract and governance flows. Record the resulting transaction identifiers. Do not substitute invented receipts or pre-completed approval records.
3. Approve narrowly scoped visitor access and the intended application read grant. Keep administration and reviewer credentials private.
4. Verify the permitted, denied and disclosure cases with the exact accounts and endpoint that visitors will use.
5. Confirm that authority, credentials and policy validity cover the session, and that a sign-out followed by sign-in preserves access to the same records.

The sample data file is a set of business inputs, not an installer, database restore or authorization override. Preserve existing records when populating a retained workspace. If a sample identifier already exists, compare it with the intended input and resolve differences before creating or changing anything.

## Help during a session

For invited console access, first confirm the selected account and organization. If verification has expired, renew the existing session. Do not create a replacement authenticator, broader role or duplicate approval to work around the error.

Share the failing step, request reference, approximate time and a redacted screenshot through [support](../SUPPORT.md). Keep passwords, cookies, authenticator responses and private keys out of screenshots and issue reports.

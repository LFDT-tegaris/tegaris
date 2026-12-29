# Integrate an application

Start with one business operation and define which data the caller may receive. To connect it to Tegaris, prepare a workload identity, scoped permissions, an active policy and a governed runtime endpoint. Plan how the application will reconcile a write when its response is lost.

This guide covers the integration sequence and caller responsibilities. Check the selected release's [support limits](../releases/README.md), identity and custody options, and network requirements before implementation. Use contracts from the same revision as the deployed runtime.

## Separate the integration surfaces

| Surface                                    | Intended caller                                                                  | Use                                                                      |
| ------------------------------------------ | -------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Administration console and its control API | Authenticated human administrator or reviewer through the supported session flow | Configure identities, contracts, policies, reviews and releases          |
| Governed application endpoint              | Admitted workload using the selected runtime's authentication contract           | Submit permitted application reads and writes                            |
| Service-to-service interfaces              | Authenticated services with the specified transport identity and metadata        | Internal coordination between deployed components                        |
| Event and evidence interfaces              | Authorized consumers within the relevant scope                                   | Observe permitted outcomes, reconcile progress and investigate decisions |

Do not turn a console session cookie into a service credential. The [Control API schema](../../schemas/openapi/openpc-control-api.openapi.yaml) is a same-origin BFF session contract. It is not a universal bearer-token API for bank applications. Select the runtime/workload contract appropriate to the intended application path.

## Step 1. Define a narrow integration case

Use a synthetic contract and two independent test organizations. For example, one organization may read selected fields of a payment-instruction record while another is denied that record. The example should contain fabricated identifiers and values, with no real customer data or funds.

Keep a record of the planned scenario.

- The caller's organization, workload and required role.
- The contract, network, method and relevant argument constraints.
- The data that may be returned, including receipt and event visibility.
- The decision inputs required by the policy and their freshness assumptions.
- The expected denial for an unauthorized or foreign-organization caller.
- The durable reference used to investigate an uncertain write.

Agree on the expected result before implementation. A successful HTTP response alone is insufficient evidence of correct disclosure or execution.

## Step 2. Admit identity and credentials

Select the identity path the deployment uses. For a wallet client, confirm the member, assignment, chain and wallet binding, then follow [wallet authentication](#wallet-authentication-and-a-direct-read). For a workload, check certificate admission and the trusted target.

For the workload path, register the workload under the correct organization using the supported administration workflow. Bind credentials and wallets through their owning services, then verify the effective authority. A registered credential and an active permission grant are different records.

Keep signing keys in the application's wallet or custody provider. Store application credentials using the institution's chosen secret-management process. Development account passwords and local signing fixtures are unsuitable for production deployment.

Test an expired credential and a revoked grant independently. A failure caused by expiry does not demonstrate that live revocation is enforced. Request-body identifiers must never be accepted as replacements for authenticated identity.

## Step 3. Configure the governed resource

Confirm the modules required by the selected application path, including their full dependency closure. Each required module must have a current enabled binding in the same privacy workspace. Use the [module operations guide](../operations/modules.md) for the publisher handoff and governed registration, installation and activation. A checked-in manifest, registered release or healthy service is insufficient evidence of an enabled runtime binding.

Retain the exact manifest and configuration identities supplied by the owning service. If bindings are missing, resolve that setup before preparing a policy version. Module activation does not admit workload credentials or grant their authority. Verify those independently as described in Step 2.

Import the canonical ABI and register the contract definition, establish its network/runtime binding, and select the operations the workload needs. Confirm that a contract address belongs to the intended chain and binding. An address string alone is not a complete resource identity.

Define the smallest useful policy. Include argument restrictions and disclosure rules where applicable. Test both allowed and denied inputs before requesting approval. See the [console workflow](../user-guide/README.md).

## Step 4. Review, publish and observe activation

An authorized reviewer must evaluate the selected policy version and its effect. After approval, publish the intended release and inspect the target's activation state. Retain the version and release identifiers used for the evaluation.

Do not begin an application acceptance test against an unconfirmed target and then attribute its behavior to the new policy. A target may still be enforcing an earlier version, or its state may be unavailable.

### Check the activation prerequisites

Complete the runtime configuration before requesting short-lived approval. Check the following records in the same participant and privacy workspace.

| Prerequisite               | Required evidence                                                                                                                                                                                        |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Workload identity, if used | The intended application principal and credential are active. The certificate, audience and runtime binding match the target.                                                                            |
| Wallet identity, if used   | The wallet binding, submitting subject, lease, chain and target match. Confirm lease adoption before making a protected request.                                                                         |
| Runtime discovery          | The target is currently available through its required authenticated discovery connection. Retain its current revision and predecessor generation.                                                       |
| Provider                   | Each required provider has current qualification for its selected configuration, chain, capabilities and fingerprint.                                                                                    |
| Facts and projections      | Check each source the selected policy uses. Verify its admission, projection, signatures, freshness and coverage at the intended target.                                                                 |
| Policy and release         | The intended release is `PUBLISHED`, with the expected immutable policy, artifact and dependency identities.                                                                                             |
| Current approval           | Approval and authenticator proof cover the exact activation intent and remain valid when that intent is consumed. Historical publication approval alone does not establish current activation authority. |

Read the release's activation preview before creating the occurrence. Check every target and the reported cohort totals. After requesting activation, retain both the occurrence reference and operation reference. Follow their supported readback routes. An accepted response establishes that the service accepted the request, not that a target installed the policy.

### Separate publication, installation and application behavior

Each observation determines what to verify next.

| Observation                             | What to verify next                                                                                                        |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Release is `PUBLISHED`                  | Confirm the intended activation occurrence and exact target cohort.                                                        |
| Occurrence is `REQUESTED` or `STAGING`  | Inspect its original operation and target work. Application execution remains unconfirmed.                                 |
| Occurrence is `ACTIVE_MATCHED`          | Confirm that every intended target reports the installed runtime generation and selected policy generation.                |
| Target reports the expected generations | Authenticate the actual application and submit a permitted request through the governed endpoint.                          |
| Permitted request succeeds              | Submit a valid request outside that application's grant and confirm an explicit policy denial without a successful result. |

The policy generation identifies compiled policy semantics. The runtime configuration generation identifies the installed combination of policy, provider, projection and target. Record both. They are different digests and should not be compared for equality.

### Handle expiry or a changed target before execution

If the approval has expired, check whether execution started. Read the current occurrence, target revision, installed predecessor and any outstanding work. Renew only through an eligible approval flow for the intended policy. A replacement configuration or changed permission requires its own review. Preserve the original release and activation references. If dispatch has started, reconcile the existing operation before requesting another.

## Step 5. Construct requests from the selected contract

Use machine-readable schemas from the same revision as the runtime. Validate required fields, formats, versions and enums before sending a request, while retaining server-side checks as authoritative.

For JSON-RPC integrations, the familiar JSON-RPC body is only one part of the request. This example shows the body for a receipt request. Supply authentication separately.

```json
{
  "jsonrpc": "2.0",
  "id": "receipt-evaluation-1",
  "method": "eth_getTransactionReceipt",
  "params": ["0x1111111111111111111111111111111111111111111111111111111111111111"]
}
```

The transaction hash is synthetic. Replace it with a transaction from the intended test network that the workload is entitled to inspect. The selected policy must permit the method, and the receipt must pass the applicable disclosure checks. Supply the required transport authentication and invocation context using the selected runtime's contract. Do not invent headers or bypass the governed endpoint when a request is denied.

### Wallet authentication and a direct read

Use the [wallet client](../../scripts/operations/wallet-rpc-client.ts) and [wallet protocol](../../packages/security-kernel/src/wallet-rpc.ts) with a registered wallet. Supply `identityUrl`, `rpcUrl`, `signMessage` and a scope containing `participantId`, `privacyDomainId`, `targetRuntimeId` and `walletBindingId`. Use the signer in the caller’s custody. Keep the client instance private to that identity and target.

Call `client.connect()` once for the initial challenge and lease. Check the returned audience and expiry. Wait for the same lease to be effective on the serving target before issuing a request. A deployment that can observe renewed leases can provide `waitForInstallation` for renewal. The callback must resolve only after the exact replacement lease has reached Runtime. If issuance has an uncertain outcome, reconcile it before requesting another.

The example expects that connected client, Counter’s registered lowercase hexadecimal address and a canonical hexadecimal block quantity matching the verified anchor. The selector is for `value()` with no arguments. It expects a single ABI-encoded unsigned 256-bit result.

```js
async function readCounter(client, address, blockQuantity) {
  const { status, body } = await client.request({
    jsonrpc: '2.0',
    id: 'counter-1',
    method: 'eth_call',
    params: [{ to: address, data: '0x3fa4f245' }, blockQuantity],
  });
  if (
    status !== 200 ||
    body?.jsonrpc !== '2.0' ||
    body.id !== 'counter-1' ||
    body.error !== undefined ||
    typeof body.result !== 'string' ||
    !/^0x[0-9a-fA-F]{64}$/.test(body.result)
  ) {
    throw new Error('Counter read did not return the expected result');
  }
  return BigInt(body.result);
}
```

Compare the value with an authorized reference for the same block and calldata. Run the negative case with a separate client. A client parsing error or an unavailable service cannot prove a policy denial. For a nested read, check the [downstream evidence](../user-guide/contract-interactions.md) as well.

### Private submission and disclosure

A wallet submission uses `eth_sendRawTransaction`. In the protected interface the first parameter contains the signed transaction. The optional second parameter specifies `privateFor`. For a human recipient the shape is `{ kind: 'HUMAN', identitySubjectId: viewerSubjectId }`. Use the recipient’s Identity subject in this Participant. A wallet address or principal ID is the wrong identifier. Keep the audience at the protected boundary. See the [Admin Web client example](../../apps/admin-web/components/ptv-client-guide.tsx).

For a submission by A naming B, keep the transaction hash and test both `eth_getTransactionByHash` and `eth_getTransactionReceipt` as A, B and an unrelated C. Each permitted viewer needs current access to the requested RPC and disclosure. A current Viewer permission alone cannot add C to this historical audience. Check separately which receipt logs can be disclosed. Standalone log queries and subscriptions use Event rules.

### Workload authentication in the local runtime

The local workload path uses a client certificate to authenticate the workload to Identity, then carries the returned signed assertion to the governed endpoint. This is separate from console sign-in. The sequence below describes the implemented local development adapter. It is not a promise that another deployment exposes the same Identity listener.

Use this alternative only when the operator has provisioned the [Identity mTLS listener](../../services/identity-service/src/domain/local-workload-mtls.ts) and [target workload header](../../services/fleet-controller/src/runtime_target_service.rs). The names beginning with `TEGARIS_` in these examples are shell variables for the caller. The local installer does not export them. Use a fresh, private directory outside the source tree for each attempt. Stop on any failed command and dispose of assertions and private response files under your credential policy.

Before trying it, obtain these values from the operator of your isolated workspace.

| Input                             | Required value                                                                                    |
| --------------------------------- | ------------------------------------------------------------------------------------------------- |
| Identity origin                   | The HTTPS origin of the workload mTLS listener, with a certificate matching its hostname          |
| Governed endpoint                 | The complete HTTPS runtime URL, including its configured path                                     |
| Trust certificates                | The CA files used to verify each server. These may differ                                         |
| Workload certificate and key      | The credential admitted for this application, accessible through its approved custody arrangement |
| Privacy domain and runtime target | The exact UUIDv7 identifiers for the authorized context and admitted target                       |
| Policy and activation             | A current target configuration permitting the method and inputs being tested                      |

Do not use the console hostname as a guessed workload-authentication endpoint. The local adapter's listener must already be configured and reachable from the application network.

#### 1. Request a runtime-bound assertion

Send `POST /internal/v1/workload/authenticate` over mutually authenticated TLS 1.3. The server derives workload identity from the verified client certificate. The request selects the runtime context. It does not supply a principal or grant authority.

```json
{
  "runtimeContext": {
    "privacyDomainId": "018f0000-0000-7000-8000-000000000201",
    "targetRuntimeId": "018f0000-0000-7000-8000-000000000301"
  }
}
```

These identifiers illustrate the shape. Substitute the identifiers returned by your own workspace. Both fields are required when `runtimeContext` is present, and additional fields are rejected. Runtime requests need the runtime-bound assertion. A successful identity response without that assertion is insufficient.

For a command-line evaluation, place that JSON in a private `runtime-context.json` file and set the following variables to the operator-provided values. Supply paths to certificate files, keeping their contents private.

```sh
umask 077
curl --silent --show-error --fail-with-body \
  --tlsv1.3 --tls-max 1.3 \
  --cacert "$TEGARIS_IDENTITY_CA" \
  --cert "$TEGARIS_WORKLOAD_CERT" \
  --key "$TEGARIS_WORKLOAD_KEY" \
  --header 'Content-Type: application/json' \
  --data-binary @runtime-context.json \
  --output workload-authentication.private.json \
  "$TEGARIS_IDENTITY_ORIGIN/internal/v1/workload/authenticate"
```

Continue only after a successful HTTP response containing `runtime.assertionCoseSign1`. The local adapter returns `400` with `PC-IDENTITY-1006` for a JSON request that fails its schema, and `401` with that code when workload authentication fails. Invalid JSON syntax, unsupported content types and body-size limits can be rejected earlier by the HTTP framework with a different response. A TLS failure occurs before the HTTP handler. Inspect certificate validity, trust, hostname and credential admission separately.

#### 2. Encode the assertion for the runtime header

Identity returns `runtime.assertionCoseSign1` as base64. The local runtime request header carries the same bytes as hexadecimal. Decode the base64 first, then encode those bytes as hexadecimal.

```sh
node --input-type=module <<'JS'
import { readFileSync, writeFileSync } from 'node:fs';

const response = JSON.parse(readFileSync('workload-authentication.private.json', 'utf8'));
const assertion = response.runtime?.assertionCoseSign1;
if (typeof assertion !== 'string' || assertion.length === 0) {
  throw new Error('Identity did not return a runtime-bound assertion.');
}
const hex = Buffer.from(assertion, 'base64').toString('hex');
if (hex.length === 0) throw new Error('The runtime assertion is empty.');
writeFileSync('runtime-header.private.txt', `x-openpc-identity-assertion: ${hex}\n`, {
  mode: 0o600,
  flag: 'wx',
});
JS
```

The exclusive file creation prevents silently replacing a previous attempt's header. Keep these files in a private working directory outside the checkout. Assertions are authentication material. Do not print them in diagnostic logs or attach them to an issue.

#### 3. Submit one governed read

Save the JSON-RPC body being tested in `rpc-request.json`. For the receipt example above, use the actual transaction hash returned by the test workflow and confirm its method and disclosure prerequisites. A contract read additionally needs the permitted contract, canonical calldata and block selector.

```sh
curl --silent --show-error \
  --tlsv1.3 --tls-max 1.3 \
  --cacert "$TEGARIS_RPC_CA" \
  --cert "$TEGARIS_WORKLOAD_CERT" \
  --key "$TEGARIS_WORKLOAD_KEY" \
  --header 'Content-Type: application/json' \
  --header @runtime-header.private.txt \
  --data-binary @rpc-request.json \
  --output rpc-response.private.json \
  --write-out 'HTTP %{http_code}\n' \
  "$TEGARIS_RPC_URL"
```

The header file keeps the assertion out of the command's argument list. Inspect both the HTTP status and JSON-RPC body. A JSON-RPC error is not a successful application result merely because a connection completed. Conversely, an HTTP error can still contain the permitted structured diagnostic that explains the decision.

Obtain a fresh assertion immediately before use. If a write has an uncertain outcome, reconcile its original request. The commands above demonstrate one read only.

## Step 6. Interpret outcomes explicitly

| Observation                              | Application behavior                                                     |
| ---------------------------------------- | ------------------------------------------------------------------------ |
| Permitted read with data                 | Consume only the returned authorized projection                          |
| Permitted empty result                   | Preserve its meaning. Do not assume a hidden record is absent            |
| Denial                                   | Retain the safe error and stop the unauthorized action                   |
| Required input unavailable               | Treat the decision as unavailable. Do not substitute a permissive policy |
| Configuration conflict or stale revision | Re-read and reassess the intended change                                 |
| Write accepted but final outcome unknown | Track the original operation and reconcile before resubmitting           |
| Rate or capacity response                | Follow the endpoint's retry contract and bounded backoff                 |

Execution permission and disclosure permission are separate. A transaction accepted for submission does not grant the caller unrestricted access to its receipt, related records or events. A chain inclusion observation also does not automatically establish the finality required by an application workflow.

## Idempotency and uncertain writes

Create an idempotency key for one intended mutation where the API requires it. Retain the request's canonical intent and returned operation reference. Reusing a key with different content is a conflict. Using a different key after a timeout may submit another operation.

After a lost response, query the original outcome through the authorized read path. Distinguish not found, not visible, pending, failed and unavailable using the actual contract. Do not equate absence of a visible response with proof that nothing happened.

## Events and reconnection

For Ethereum logs, start with the [wallet Event reader](../../scripts/operations/event-reader/README.md). Use `eth_getLogs` for the selected address and block range. Over the protected WebSocket connection, check the `eth_subscribe` response, retain its subscription ID and compare each notification with the expected contract and topics. On completion, send `eth_unsubscribe` for the same ID and confirm the result is `true`. A successful subscription alone does not establish delivery.

For example, a synthetic transaction emits both `ValueChanged` and `SecondaryChanged`. If A may see only the first event, B may see both and C has no Event permission, compare the logs each caller actually receives. Verify C’s rejection separately from an empty range or a quiet connection. A receipt read and a standalone Event query exercise different controls.

For service event envelopes, consult the [AsyncAPI contract](../../schemas/asyncapi/openpc-events.asyncapi.yaml). Keep the durable cursor or receipt required by the selected interface. Reauthorize when reconnecting. A transport connection or previous subscription is not perpetual access.

Test duplicate delivery, ordering changes, reconnect after interruption, revocation while disconnected and chain reorganization where relevant. Do not reconstruct confidential payloads from metadata that the caller is not entitled to combine or disclose.

## Build the application adapter

Keep transport authentication, business intent, response interpretation and reconciliation explicit in the application's integration layer. This structure is implementation guidance, not a supplied SDK or an additional API contract.

### Bind configuration to one environment

Resolve the intended endpoint, expected peer identity, organization/privacy context, workload credential reference and contract/runtime version together. Keep the credential material in the approved secret store rather than the application configuration file. A hostname or request-body organization identifier does not establish authenticated authority.

Test with at least two independently authorized scopes. A connection pool or shared client must not carry one caller's context into another request. Include concurrent requests from both scopes in the test. A sequential happy path can miss context reuse. When credentials or selected context change, invalidate dependent cached results and in-flight responses before showing them to the next caller.

### Persist the identity of an intended write

Before sending a governed mutation, retain enough protected application state to identify the same intent after a process restart. Use the contract to determine which fields apply.

| Item                                         | Why the application needs it                                                                     |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Application business reference               | Associates the technical operation with the institution's workflow. It does not grant authority. |
| Authenticated scope and selected environment | Prevents recovery against the wrong organization, privacy context or deployment.                 |
| Exact action, resource and precondition      | Identifies what the caller intended to change and the version it reviewed.                       |
| Idempotency key and canonical intent binding | Distinguishes a retry of the same request from a different mutation.                             |
| Returned operation and attempt references    | Supports authorized readback and investigation of the original work.                             |
| Last authoritative observation and its time  | Keeps an unavailable status read from overwriting a known outcome with an invented result.       |

These records can contain sensitive business data. Apply the institution's access and retention controls. Publish only a synthetic reproduction when contributing a bug report. Correlation identifiers and safe error codes usually belong in routine diagnostics. Credentials, session cookies, private keys and confidential request bodies do not.

### Separate submission from reconciliation

Treat a transport timeout as an uncertain observation. Reconcile using the exact original operation or other durable lookup defined by the endpoint. An administrative operation UUID, runtime operation URN, attempt identifier and transaction hash have different purposes. Keep distinct fields for them. The [interface guide](../reference/interfaces.md#keep-administrative-and-transaction-records-separate) explains their schema differences.

If the initial response was lost before the application learned the operation identifier, use only the endpoint's documented same-intent recovery or retry mechanism. Do not invent an idempotency-key lookup route, broaden a search across organizations or generate another key merely to obtain a new response. If the interface provides no safe way to determine the result, retain an unresolved state for operator investigation.

Bound status polling according to the deployment's capacity and the endpoint's contract. Expiry of a client-side polling deadline means observation has stopped. It does not cancel or fail the server-side operation. Resume readback of the same operation after reconnect or restart.

### Keep errors actionable without widening access

| Result                                  | Adapter behavior                                                                                                                    |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Authentication failure                  | Recover the supported session or workload authentication, then re-read the original state before any uncertain mutation is retried. |
| Authorization denial or hidden resource | Preserve the safe result. Do not probe alternate organizations, endpoints or identifiers to disclose the hidden record.             |
| Conflict or stale precondition          | Read the permitted current representation and return the changed assumptions for review. Do not silently replace the precondition.  |
| Rate limit                              | Follow the documented rate-limit fields and use bounded retry behavior for eligible requests.                                       |
| Service or transport unavailable        | Keep the last known observation and show that freshness is unavailable. An uncertain submitted write still needs reconciliation.    |
| Unrecognized state or invalid response  | Stop automatic progression, retain a redacted diagnostic and investigate the version/contract mismatch.                             |

Use the chosen interface's actual status and error schema when implementing this table. Administrative HTTP problems, JSON-RPC errors and service RPC errors are different encodings. A generic HTTP-only interceptor cannot interpret every surface correctly.

## Verify the institutional boundary

Exercise failures at the boundaries the application actually uses. For a synthetic governed write, interrupt the response after submission and restart the application before reconciliation. Verify the original operation and resulting resource, and check that recovery did not create a second effect. A successful second submission with a new identifier does not prove recovery.

Repeat permitted and denied reads with the second organization, including receipts and events. Revoke a still-current grant separately from credential expiry, and test reconnect after that change. Where the workflow depends on blockchain confirmation, exercise its configured finality and reorganization behavior rather than treating a returned transaction hash as completion.

Retain the tested identity/custody provider configuration, network path, runtime version and evidence-system integration in the institution's private qualification record. Scope the result to that configuration. A local fixture passing does not establish support for every enterprise provider or production topology. Use the [validation matrix](../evaluation/README.md) to record completed cases and explicit gaps, and the [operations guide](../operations/README.md) for deployment and recovery responsibilities.

## Integration completion record

Before calling an integration ready for wider evaluation, retain its source/runtime versions, identity setup, policy/release references, endpoint identity, allowed/denied results, recovery results and known limits. The [validation plan](../evaluation/README.md) provides a matrix. Do not include secrets in the record or publish private deployment details in a contribution.

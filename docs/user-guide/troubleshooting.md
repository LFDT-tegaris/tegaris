# Troubleshooting

| Symptom                          | First check                                                                                       | What to preserve                               |
| -------------------------------- | ------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| Startup stops                    | Inspect the first failed job with `docker compose ps -a` and its logs                             | Volume set and migration receipts              |
| Sign-in redirects incorrectly    | Check loopback resolution for `openpc-idp.localhost`, published ports and the registered callback | Existing Keycloak realm and issuer             |
| Invitation cannot be completed   | Verify the original maker session and approval state                                              | Original invitation tab and sealing key        |
| An approval times out            | Read the original request and committed state before retrying                                     | Request ID and the exact proposed revision     |
| A published policy has no effect | Compare the target, active generation and installation receipt                                    | Publication and activation identifiers         |
| A nested method fails            | Compare the root rule, analysis, profile and current downstream grants                            | Canonical block and sanitized decision reason  |
| A transaction cannot be read     | Compare its recorded audience with the viewer’s current permissions                               | Transaction reference in private evidence only |
| A write times out                | Reconcile submission and mining before any retry                                                  | Original hash and operation identifier         |

Treat a timeout or service error as an unknown outcome until the owning
service confirms it. Never resolve an incomplete operation by editing a
signed record or unlocking a database row by hand. See [operations](../operations/README.md).

## Envoy cannot read a configuration file

If the logs report an unreadable file under `/etc/envoy/`, check the permissions
on the corresponding read-only bind mount. A restrictive host umask can
make tracked YAML files readable only by the checkout owner. The container
runs as a different user.

On a private checkout, verify the files against the tag before restoring the
usual read permissions on the three configuration files used for fresh startup.

```sh
chmod 0644 deploy/local/gateway.yaml deploy/local/runtime-envoy.yaml deploy/local/runtime-ads-client-secret.yaml
docker compose up -d --no-deps --no-build envoy runtime-envoy
```

The third file contains paths to TLS material. Keep permissions on actual
keys, credentials and the entire `volumes/` tree unchanged.

## Collect a minimal diagnostic record

Record the source revision, operating system, pinned tool versions, command or console task, selected organization, expected result, actual result and any safe request/operation identifier. Keep credentials and private deployment details in the environment's approved private channel.

```sh
docker compose ps -a
docker compose logs --tail=50 init control-migrate fact-migrate candidate-index-migrate
```

Inspect logs locally. Redact all credentials and private inputs before sharing a diagnostic record.

## Setup and migration failures

Confirm the checkout, tool versions, external network, ports, mount ownership and available storage against [local setup](../../deploy/local/README.md). If the configuration validates but startup stops, identify the first failing job and check its dependencies. Keep the logs, checksums and data directory together. For an older schema, check [compatibility](../releases/compatibility.md) before continuing. Avoid deleting migration receipts or editing them to make the installer proceed.

## Sign-in failures

| Observation                                  | Check                                                                                                                                  |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| Console cannot start sign-in                 | Identity-service health, configured issuer and authorization endpoint                                                                  |
| Sign-in unsuccessful                         | Start a fresh attempt and check the account details supplied by your administrator. An expired sign-in request requires a new attempt. |
| Provider page opens but callback fails       | Exact callback URI, issuer response, cookie handling and provider token/JWKS reachability                                              |
| Browser works but server-side exchange fails | Service-to-provider DNS, network path and certificate validation                                                                       |
| Wrong organization or missing actions        | Membership, selected context, effective role/grants and required authentication                                                        |
| Hosted demo fails after changing hostname    | Configured origin, callback and account issuer bindings. Preserve an existing workspace and its recovery records                       |

Keep issuer and endpoint protocols consistent. Preserve the exact registered callback. Do not bypass TLS warnings, loosen issuer checks or rewrite credential rows to force a login. See [hosted setup](../development/hosted-demo.md).

### Repeated session checks when changing pages

Check **Session and context**. Distinguish an unavailable status read from a signed-out account. If the problem recurs, record the browser version, page transition, time and safe error reference. Never send browser storage, tokens, cookies or a raw network capture.

## Authenticator and workspace selection

Enrollment adds a credential. Verification uses an existing one. Check **My authenticators** in the intended account. Complete a required step-up before opening restricted assignments or proposals. If verification succeeds but the resource remains unavailable, inspect current membership and permissions with an authorized administrator.

### No authenticator prompt appears

1. Keep the console tab open and check for a browser or operating-system authentication dialog. A prompt can be behind another window.
2. Confirm that you opened the intended console hostname and account. An authenticator registered for another relying-party identity or account may not be offered.
3. Use a browser and authenticator supported by the deployment. Check whether your organization requires a physical security key, device unlock or another approved verification method.
4. Let the current request finish, cancel it through the browser, or wait for its timeout. Start one new verification attempt after the account controls return.
5. If the problem repeats, retain the browser/OS versions, the visible message, the time and the selected environment for support.

Do not work around a missing prompt by disabling user verification, editing a credential identifier or registering a replacement outside the account-recovery process. Never send a passkey, recovery secret or authentication QR code with a support report.

### Verification times out or is cancelled

The expired request cannot be completed by approving its old prompt later. When ready, select the intended context and begin a new verification. Use the authenticator already registered to that account. The console still verifies the returned assertion and the selected context. A late browser response is not permission to enter a workspace.

This timeout concerns the authentication step. If a separate business operation was submitted and its response was lost, follow [timeouts, retries and recovery](#timeouts-retries-and-recovery) before submitting that operation again.

### Verification succeeds but the expected workspace is unavailable

Inspect the context shown after the page reloads. A successful authenticator response does not grant membership, a role or access to another organization. Ask an authorized administrator to check the account's current membership and effective authority for the intended Participant/privacy context.

A session change in another tab can invalidate a pending attempt. Recheck the current account and context before starting another action. If the result of a context-selection request is unclear, reload the account page to read the current session. Do not assume the selection succeeded from the authenticator dialog alone.

### An authenticator is lost or cannot be used

Use the deployment's approved account-recovery process. Register a replacement only after the required recovery and fresh sign-in steps. Changing accounts, editing records or using a colleague's authenticator does not establish authority to recover the original account.

See the [console guide](README.md#account-security-and-working-context) for the normal sequence and [private security reporting](../../SECURITY.md) if the problem indicates an authentication or isolation defect.

## Review, publication and runtime failures

An unavailable approval may reflect the wrong reviewer, expired authority, stale request or missing step-up authentication. Inspect those conditions independently. The requester must not substitute their own approval for the required reviewer.

For an approved policy that appears ineffective, inspect the release and target activation state. Confirm the request reached the intended governed endpoint and the target/version being investigated. Do not attribute a request to a policy merely because its review was approved.

For a denied or unavailable read, inspect identity, scope, disclosure policy and required decision-input validity. Do not route around the governed endpoint to obtain the missing result.

## Timeouts, retries and recovery

A timeout can occur before admission, during execution or after a durable effect whose response was lost. Preserve the original idempotency key, intent and operation reference. Query the recorded outcome before retrying a write.

Do not treat a new key as a harmless retry. Do not infer failure from an unavailable status read. If state remains uncertain, retain the uncertainty and use the supported reconciliation path.

After restart, confirm service identities, selected data root, database state and relevant operation readback. Health checks establish service readiness, not business-effect correctness. See [operations](../operations/README.md).

### Expired or interrupted approvals

Locate the original request in its review workflow. Check the selected Checker, expiry, revision, operation result and any effect already committed. Continue an eligible request with the original intent. When the service confirms an expired, unused request, prepare a fresh proposal against the current state. An expired challenge alone cannot tell you what happened to an earlier submission.

### Copying a reference

Use the complete reference from the authorized detail page. Check that any copied value belongs to the right resource and scope. A shortened table label or a screenshot of part of an ID can identify the wrong operation.

## Reporting and escalation

Share a report with authorized reviewers only after removing passwords, session cookies, authorization codes, personal data, confidential contract inputs and private infrastructure details. A small synthetic reproduction is more useful than an unreviewed log archive.

Include completed and unrun checks explicitly. If the issue could violate identity, authorization, disclosure or evidence integrity, use [private security reporting](../../SECURITY.md). See [SUPPORT.md](../../SUPPORT.md) for the report structure.

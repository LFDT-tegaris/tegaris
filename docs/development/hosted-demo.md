# Hosted evaluation

This distribution supports a [local demonstration](../demo.md).
Keep the development identity provider, databases, signing services and
operator interfaces isolated. Do not expose their listeners to the internet.

A hosted demonstration needs an owner, dedicated identities and credentials,
reviewed TLS and callback origins, synthetic data, access limits and a
teardown plan. Review the [privacy boundary](../security/privacy-model.md)
and [certificate lifecycle](../operations/certificates.md) before proposing
a deployment. No hosted endpoint or shared account is provided.

## Prepare the session

Use a dedicated deployment with its own data directory. Record the approved public origin, exact redirect URI and issuer for the browser and for the service validating tokens. Check HTTPS and redirect destinations from the audience network. Keep service authentication on private routes. A reverse proxy pointing to the local console cannot supply these controls on its own.

Open a fresh browser profile. Check discovery, login, return to the intended origin, authenticator verification, organization selection and sign-out. Repeat after restarting the reviewed deployment. Remove session tokens, invitation URLs and cookies from any recordings.

### Keep the two review sessions open

Use separate browser profiles or separate browsers for the maker and checker. Separate tabs in the same profile share sign-in state and cannot reliably keep the two accounts independent. Verify each account in the intended workspace before starting the first request.

Keep the maker’s original session active until the approved request has executed and its result has been read back. Signing out, replacing that session or changing workspace can make its approval unusable for execution. Preserve the original request and use its supported continuation when available. Do not submit a duplicate to work around that restriction.

### Check the workflow prerequisites

Read back the deployment’s current state before starting the walkthrough.

- The deployment's authority permits the intended runtime operation and remains valid for the whole walkthrough. Check its current scope and expiry separately from the presenter's administrative role. A working contract-registration or approval screen does not establish that application access is usable.
- The modules required by the chosen workflow and their dependencies have current enabled bindings in the intended privacy workspace. Follow [module setup and activation](../operations/modules.md) if registration, installation or activation is incomplete.
- The application workload has a current credential, and its role assignments, authority envelope and capability permissions cover the intended operation. Record the credential's expiry and allow enough time to complete the demonstration. Successful human sign-in does not renew application credentials.
- The contract definition, ABI, test-network deployment and runtime binding refer to the same synthetic application.
- The requester and independent reviewer can access the intended records with their own accounts and existing authenticators.
- If recovery is included in the demonstration, the named recovery operator has the effective recovery action and scope for that scenario. Check the assignment, role and issuing envelope. A workspace administrator label or ordinary target-update permission is insufficient. See [recovery authority](../operations/README.md#verify-recovery-authority-before-an-incident). If an ordinary activation stops unexpectedly, retain the original operation and investigate it before continuing.

### Check authority deadlines

Record the earliest expiry across the session, credentials, authority envelopes, installed policy, wallet lease, provider qualification and signed data the example uses. Allow time for the review and the final request. If a renewal is needed, verify that the consuming service installed the replacement before inviting visitors.

Use the [demonstration guide](../demo.md) to prepare inputs. Rehearse one permitted and one denied request. If a request times out, read its original status and any existing evidence before offering to repeat the action. Follow [troubleshooting](../user-guide/troubleshooting.md).

## Close the session

Remove temporary access, end sessions, retire the demonstration credentials and check that public routes have closed. Retain only approved, redacted evidence with a named custodian.

## Completion record

Record effective issuer, route checks, source/artifact versions, sign-in, restart and unresolved operating limits in the environment's private record. Distinguish an authenticated session from completed authenticator enrollment and a full console workflow. A working sign-in page alone does not establish either.

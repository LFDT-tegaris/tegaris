# Standalone local onboarding

Use a fresh, isolated development host. Complete the [Docker startup checks](README.md#check-startup)
first, including all three migration jobs. Run commands from the repository root
with the default project, service names, ports and database settings. The local
adapters assume these defaults. Stop if the host already has an installation.
Do not copy another installation's volumes, signing keys or run records.

## Create the accounts

In the [Keycloak console](http://openpc-idp.localhost:53006/admin/), sign in
as `openpc-local-admin` using the private credential described in the
[local guide](README.md#provision-access-after-startup). Switch to the
`openpc` realm. Under **Users**, create five distinct enabled accounts.

- Two Platform operators will propose and independently approve the Participant.
- Two initial Participant administrators will manage its modules and invitations.
- One ordinary member will accept the first invitation.

Give each person a unique username, name and email. Verify ownership before marking
an email verified. Set credentials privately under **Credentials**. Keep the
imported client settings and default realm permissions. Self-registration is
disabled. Keycloak authenticates users but cannot confer Tegaris authority.

Use a separate browser profile for each person and a passkey-capable browser.
Always open [Admin Web](http://localhost:8080) at that exact origin.

## Prepare and activate the Platform

Replace the two example usernames with the exact Keycloak usernames. Supply
both together. The installer resolves their provider IDs and signs them in
order. Save the printed Platform installation ID for module packaging.

```sh
docker compose run --rm --no-deps \
  -e OPENPC_LOCAL_PLATFORM_MAKER=platform-maker \
  -e OPENPC_LOCAL_PLATFORM_CHECKER=platform-checker \
  init /app/adapters/platform-initial-install.mjs
```

Stage Foundation while the installation is still `PREPARING`. Reload the
services that consume the projected keys and policy. Wait for the services to
be ready before opening the browser sessions.

```sh
docker compose run --rm --no-deps init /app/adapters/foundation-policy-stage.mjs
docker compose up -d --no-deps --no-build --force-recreate signing-provider identity-service participant-service policy-service control-api
docker compose ps -a
```

1. Each Platform operator signs in and chooses **Register authenticator**.
2. Both open **View policy details**. Compare the policy digest, signer,
   validity and actions. Stop if either view differs or the window has closed.
3. Each chooses **Confirm with authenticator**. Use **Refresh setup** to
   reconcile a delayed response. Wait for both confirmations.
4. The installation operator runs the activation command once.

```sh
docker compose run --rm --no-deps init /app/adapters/platform-initial-activate.mjs
```

Expect activation for two operators. Activation commits the Platform and
Foundation together and ends setup sessions. Sign in again and verify both
operators can access Platform administration before proceeding.

## Create the Participant

1. The Platform maker opens [Create Participant](http://localhost:8080/platform/participants/create),
   names the Participant, nominates both administrators using their verified
   emails, selects the other Platform operator and requests approval.
2. The checker opens [Platform reviews](http://localhost:8080/platform/reviews)
   and approves the matching request. The maker returns to the original
   request, commits it and saves both invitation links privately.
3. Deliver each link only to the intended administrator. Each accepts in
   their own browser profile, signs in with the nominated account and
   completes authenticator enrollment and confirmation.
4. In [Participants](http://localhost:8080/platform/participants), verify an
   active Participant and two active administrators in the same privacy domain.
   Record the Participant and privacy-domain UUIDs separately from the
   Platform installation ID.

## Prepare the module catalog

Use the [packaging prerequisites](README.md#prepare-module-releases).
Choose one profile before creating any releases. Use `normal-events` for
13 modules or substitute `privacy-explorer` for 18 including Explorer
dependencies. Explorer listeners require separate configuration.

Replace `INSTALLATION_UUID` with the Platform installation ID printed above.
Use the original images from startup. Leave run, reuse and successor settings unset.

```sh
OPENPC_LOCAL_MODULE_INSTALLATION_ID=INSTALLATION_UUID \
OPENPC_LOCAL_MODULE_PACKAGE_PROFILE=normal-events \
OPENPC_LOCAL_MODULE_SKIP_INITIALIZATION=1 \
bash deploy/local/prepare-module-releases.sh
```

This checks the signed installation against the projected trust key and
requires an initialized, empty catalog. Save the printed module names,
versions and manifest digests in order. Expect the selected release count.
If packaging was interrupted, inspect the catalog and trust files under
`volumes/local/config/` before retrying. Never empty a catalog to force a retry.

## Configure signing and enable modules

Replace both placeholders with the active Participant's UUIDs. Configure
its [receipt signer](README.md#configure-receipt-signers) once and reload
the signer and all catalog consumers.

```sh
docker compose run --rm --no-deps init /app/adapters/setup-participant-module-signing.mjs PARTICIPANT_ID PRIVACY_DOMAIN_ID
docker compose up -d --no-deps --no-build --force-recreate signing-provider identity-service participant-service policy-service control-api
docker compose ps -a
```

Once ready, select the Participant in both administrator sessions. Use
[Modules](http://localhost:8080/modules) in the printed dependency order.
Register each release with its exact version and manifest digest under R1.
Install the registered release, then enable it. For each action the maker
requests approval, the other administrator checks the exact release in
[Module reviews](http://localhost:8080/modules/reviews), and the maker
submits the approved action. Read back the new state and revision before
continuing. Confirm every required module is enabled.

## Invite the member

One administrator opens [Invitations](http://localhost:8080/invitations),
enters the member's name and verified email, leaves **Initial role** empty
and selects the other administrator. Keep the original tab open while the
checker approves in [Invitation reviews](http://localhost:8080/invitations/reviews).
Complete the request in the original tab and send the acceptance link privately.
The member opens it in a separate profile and signs in. Verify the invitation
is accepted and the membership is active for the intended Participant.

If an approval or submission times out, check the original request and
current state before retrying. Preserve the original tab, keys and signed
records. An expired approval requires a valid new approval.

Onboarding ends with active membership. Protected RPC access also requires
the appropriate scope, wallet binding, qualified providers and an active
policy installed by Runtime.

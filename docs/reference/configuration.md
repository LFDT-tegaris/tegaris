# Configuration reference

| Input                                                                           | Scope                                                  |
| ------------------------------------------------------------------------------- | ------------------------------------------------------ |
| [Root Compose file](../../compose.yaml)                                         | Service images, mounts, ports and startup dependencies |
| [Environment example](../../.env.example)                                       | Local endpoint and explicit test overrides             |
| [Configuration schema](../../config/schema/effective-configuration.schema.json) | Structure of the effective configuration               |
| [Named profiles](../../config/profiles/)                                        | Shipped profiles and supporting records                |
| [PTV override](../../deploy/local/compose.ptv.yaml)                             | An installation with provisioned PTV inputs            |

Set `OPENPC_TESTNET_RPC_URL` in a private root `.env` when a different
testnet endpoint is needed. A configured URL must still be registered
and qualified before protected use. Leave `OPENPC_TEST_TTL_OVERRIDES`
off for normal development. Avoid sharing expanded Compose output because
it can contain resolved settings.

The local gateway listens on loopback port 8080, the identity provider uses
53006 and the gateway reserves 18545 for protected RPC. Serving requires an approved target and policy. See [network prerequisites](../../deploy/local/README.md#prepare-the-external-network)
for the fixed Identity address and address pool.

## Installation sources

Keep the selected revision, schema, profile, site settings, issuer and installation trust together. The [source authentication guide](../operations/installation-source.md) describes what the original custody format requires. A local environment variable cannot replace a signed site configuration or extend an installed authorization.

## Project and data directory

The [startup helper](../../deploy/local/up.sh) creates or checks the external `openpc-local_default` bridge. Identity uses `172.18.0.2`. Dynamic addresses come from `172.18.128.0/17` in the `172.18.0.0/16` subnet. Check the subnet against host and VPN routes before startup. A different Compose project name alone will not isolate these settings.

Keep the [persistent data](../../deploy/local/README.md#persistent-data) under the project’s `volumes/` directory with the configuration that created it. Keep the directory private. Do not mix storage or credentials from two installations.

## Account and organization context

Use [standalone onboarding](../../deploy/local/onboarding.md) to prepare the five local accounts in the correct realm. An identity provider login proves who signed in. The selected Platform or Participant context determines which resources the console can request. If a member can sign in but cannot see a contract, check the invitation, active membership, selected domain and allocation before changing authentication settings.

Keep the original invitation tab and deliver each acceptance link privately to its intended user. For a new origin, check issuer, registered callback, browser cookies, authenticator relying party and service discovery together. See [hosted evaluation](../development/hosted-demo.md) before exposing any console.

## Local overrides

| Input                       | What to examine after a change                                                                                                                                                                       |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Test network URL            | Provider identity, TLS, chain, genesis, capabilities and qualification for the active configuration                                                                                                  |
| Test lifetime overrides     | Issuance time, actual expiry on the new artifact and the consumer that installed it. Existing signed expiries stay in force.                                                                         |
| Receipt replay limits       | Record and byte limits for replay storage. Keep the original signed records available under the installation’s retention policy.                                                                     |
| Participant envelope signer | Configure the complete set of endpoint, trust and client inputs using [receipt signer setup](../../deploy/local/README.md#configure-receipt-signers). Check the consuming service after replacement. |

Treat lifetime overrides as test-only controls. Recreate the affected services with the approved configuration when required. Do not use test overrides to repair expired credentials.

## Secret and certificate handling

Account records, database credentials, session material, private keys and retained manifests belong outside source control. Use private filesystem permissions and the environment's approved access process.

Public HTTPS, internal service TLS and signing-provider trust have different lifecycles. Renewal of one does not renew the others. The local fixture creates short-lived internal certificates. Inspect their real expiry and use supported renewal/recovery procedures. Do not alter retained trust records or validity timestamps to extend a test.

## Configuration-change verification

For each change, record the old and intended values privately, identify the affected services, validate the configuration and inspect the effective running state. Check the relevant user journey after restart. A successful configuration parse is not proof that traffic uses the intended endpoint or identity.

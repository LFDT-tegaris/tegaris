# Local Docker setup

Run these commands from the repository root on a Linux x86-64 development
host with Docker Engine, BuildKit and the Docker Compose plugin. The images
include the application toolchains. Preparing signed module releases later
also requires host tools.

## Check the environment

```sh
docker info
docker compose version
docker compose config --quiet
docker compose config --services
```

Use the root [compose.yaml](../../compose.yaml) with its default project
`openpc-local`. Check for existing containers, data in `volumes/local/` and
another installation using the same image tags before starting. The stack
binds loopback ports 8080, 53006 and 18545. The browser must resolve
`openpc-idp.localhost` to loopback.

Defaults work without an env file. To override the Watr endpoint, set
`OPENPC_TESTNET_RPC_URL` in a private root `.env` before startup. See
[.env.example](../../.env.example) for the available settings. Keep test
lifetime overrides off for normal development.

## Prepare the external network

Check for a Docker, host or VPN conflict with `172.18.0.0/16`. If
`openpc-local_default` is absent, create it once.

```sh
docker network create --driver bridge --subnet 172.18.0.0/16 \
  --ip-range 172.18.128.0/17 --gateway 172.18.0.1 openpc-local_default
```

For both a new and an existing network, check the address settings.

```sh
docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}}|{{.IPRange}}|{{.Gateway}}{{end}}' openpc-local_default
```

Expect `172.18.0.0/16|172.18.128.0/17|172.18.0.1`. The dynamic pool excludes
Identity's fixed address `172.18.0.2`, which Fact uses for authenticated
transport. Stop on a mismatch or conflict. Check which containers own the
network before planning maintenance. Changing only the subnet or deleting a
shared network can disrupt other installations.

## Build and start

Use the [startup helper](up.sh) to check or create the network, build each
image in order and start the stack.

```sh
sh deploy/local/up.sh
```

To check a build without starting services or replacing a Compose image,
run `docker build` from the repository root with an unused tag. For example,
this builds the support image that packages the [local providers](providers/).

```sh
docker build -f deploy/local/Dockerfile -t "openpc-build/support:$(date +%s)" .
```

For a manual startup on the prepared network, run these commands in order.
They replace the local Compose image tags and start the services.

```sh
docker compose build init &&
docker compose build identity-service &&
docker compose build participant-service &&
docker compose build policy-service &&
docker compose build control-api &&
docker compose build control-worker &&
docker compose build fact-service &&
docker compose build admin-web &&
docker compose up -d --no-build
```

## Check startup

```sh
docker compose ps -a
docker compose logs --tail=50 init control-migrate fact-migrate candidate-index-migrate
```

Initialization and the three migration jobs should exit with status 0.
Check that long-running services stay up and that configured health checks
pass. On failure, read the first failing service's logs before retrying.
Inspect logs locally and redact sensitive data before sharing.

Open [Admin Web](http://localhost:8080). The [local identity provider](http://openpc-idp.localhost:53006/realms/openpc/account)
handles sign-in. Port 18545 is reserved for protected RPC. The Runtime
target waits for approved bootstrap and policy activation before it can
serve protected requests.

### Provisioned PTV installations

Fresh installations use the generated `runtime/tls/ads-client.pem` certificate.
Fact and the Control Worker start without Participant-specific inputs.

If your installation already uses the PTV configuration below, include the
[PTV override](compose.ptv.yaml) on every Compose invocation, including
rebuilds and restarts. From the repository root, set this in each shell
before running the commands in this guide.

```sh
export COMPOSE_FILE=compose.yaml:deploy/local/compose.ptv.yaml
```

The override requires these provisioned files under `volumes/local/` and
their associated credentials and trust material.

- `ptv/fact-bridge/configuration.json`
- `ptv/runtime-configuration.cbor`
- `runtime/tls/ads-client-ptv.pem` matching `runtime/tls/ads-client.key`

Keep the override unset for a fresh installation. Selecting it does not
provision a Participant or activate a policy.

## Rebuild or stop

Rebuild and recreate one service after editing it.

```sh
docker compose build participant-service &&
docker compose up -d --no-build participant-service
```

To stop the local project, run `docker compose down`. The external network
and bind mounts survive shutdown.

## Persistent data

All persistent files are beside
the root Compose file, under `volumes/local/`:

| Folder                                        | Contents                                                           |
| --------------------------------------------- | ------------------------------------------------------------------ |
| `control-pg`, `fact-pg`, `candidate-index-pg` | PostgreSQL data                                                    |
| `secrets`                                     | Master service credentials and local CA; private to initialization |
| `credentials/<service>`                       | Only the credentials mounted by that service                       |
| `config`                                      | Local adapter configuration, module catalog and Watr URL           |
| `signing-provider`                            | Local signing provider's durable state                             |
| `keycloak`                                    | Local identity provider data                                       |
| `runtime`                                     | Runtime transport, sockets, trust and activation files             |
| `provider-sources`                            | Reserved for subsequently admitted provider configuration          |

Initialization generates missing credentials and certificates. Restarting retains
them. The [compact control installer](../../migrations/postgres/compact-v1/README.md)
requires an empty control database on first use. It accepts repeats of the
same verified package. Keep any other database with its original installer.
Fact and candidate-index migrations retain their per-file receipts.
Use the root Compose file for this installation. Its migration jobs verify
and materialize a private copy of the fresh inputs.
Do not remove credentials while retaining the corresponding databases.

The default Watr endpoint is in `.env.example` and is materialized into
`volumes/local/config/rpc.json`. To change it, set `OPENPC_TESTNET_RPC_URL` in
`.env` and rerun Compose. Recording the URL does not qualify or activate an RPC
provider. Wallet signing remains external; startup imports no wallet keys.

## Provision access after startup

No Tegaris Participants, human users, policies, approvals, provider qualifications or
activations are created. Adapter service identities and built-in action
definitions are installation inputs, not user authorization. The local identity
provider creates an administrative account for its own configuration only; its
password is in `volumes/local/secrets/keycloak_admin_password`. It does not create
a Tegaris user or grant Tegaris access. Platform administrator provisioning is a
separate, explicit ceremony.
The module catalog starts empty, so no modules are installed by startup.

Follow [standalone onboarding](onboarding.md) for the first installation.
Start with two independent Platform operators and the Foundation policy.
Once the Platform is active, onboard a Participant and both administrators.
Use the Participant and privacy-domain IDs from that installation for
[receipt signer setup](#configure-receipt-signers).

## Prepare module releases

Use Bash, Node.js 24.19.0, GNU tar and coreutils on the Docker host.
The [package profiles](module-package-profile.ts) select six releases by
default, twelve for `ptv`, thirteen for `normal-events` and eighteen for
`privacy-explorer`. The [packaging helper](prepare-module-releases.sh) includes
the `admin-web` image digest for both `normal-events` and `privacy-explorer`.

The optional [Explorer overlay](../compose/privacy-explorer.yaml) requires an
approved deployment manifest, separate service credentials and registered
OIDC settings. Packaging the module alone leaves the listeners disabled.

Initialization and module packaging both hash the [artifact lock](../../config/toolchain/artifact-lock.json).
The lock is portable across checkout locations. Use the same support image
for both steps. Previous releases used a different lock digest. For an existing
installation, retain its original lock and matching support image when
packaging successors. Mixing these digests fails module compatibility checks.

Choose the profile before preparing any releases. The default command
`bash deploy/local/prepare-module-releases.sh` runs initialization and packages
only the six foundation modules. For a fresh 13- or 18-module catalog, use the
[signed installation ID](onboarding.md#prepare-the-module-catalog) instead.
Releases are registered, installed and enabled through the governed workbench
flow; preparing a catalog does not activate a module. Each release records the
image artifacts used to build it. Rebuilding an application later does not
rewrite an already signed or installed release.

For a PTV successor on an existing installation, build the affected images sequentially, retain the
existing initialization and prepare versioned evidence explicitly:

```sh
OPENPC_LOCAL_MODULE_TMP_ROOT="$PWD/Agents/tmp/PTV-tmp" \
OPENPC_LOCAL_MODULE_REUSE_INITIALIZATION=1 \
OPENPC_LOCAL_MODULE_PACKAGE_PROFILE=ptv \
OPENPC_LOCAL_MODULE_SUCCESSOR_VERSION=1.0.1 \
bash deploy/local/prepare-module-releases.sh
```

This fixed selection includes the six foundation releases plus the compiler,
runtime and RPC/contract/argument/PTV policy modules required by their manifests.
Its inventory includes the actual Control worker and Fact runtime binaries and
image IDs as well as the existing backend/evaluator package. Old releases and
signing trust remain addressable. Preparing these twelve releases does not
install, enable or upgrade them; those operations require their normal governed
approval and activation paths. Choose a newer explicit version if `1.0.1` has
already been published; never replace a signed version.

## Configure receipt signers

After a Participant and its two administrators are active, its local module
receipt signer can be configured explicitly:

```sh
docker compose run --rm --no-deps init /app/adapters/setup-participant-module-signing.mjs PARTICIPANT_ID PRIVACY_DOMAIN_ID
docker compose up -d --no-deps --no-build --force-recreate signing-provider control-api
```

Use the actual Participant and privacy-domain UUIDs. The setup retains its
private signing material under `volumes/local/` and is intentionally limited
to that Participant's module registration, installation and activation receipts.
The optional `OPENPC_LOCAL_MODULE_SIGNER_TTL_MS`,
`OPENPC_LOCAL_MODULE_SIGNING_CERT_DAYS`, `OPENPC_FOUNDATION_POLICY_SIGNING_TTL_MS`
and `OPENPC_FOUNDATION_POLICY_IDEMPOTENCY_TTL_MS` settings control local lifetimes.

The runtime target stays running while waiting for an approved bootstrap. The
runtime proxy can therefore run without an active protected RPC listener.
This is expected before administrator/provider/policy configuration; running
containers do not establish an activated business workflow.

For the approved local module-successor flow, add the separate upgrade receipt
key after the existing Participant module signer is configured:

```sh
docker compose run --rm --no-deps init /app/adapters/setup-participant-module-upgrade-signing.mjs PARTICIPANT_ID PRIVACY_DOMAIN_ID
docker compose up -d --no-deps --no-build --force-recreate signing-provider
```

This requires the current init/provider image. It reuses the existing module
client certificate and admits only the exact upgrade receipt profile on the new
key. It preserves existing keys, grants and selections. Repeating it verifies
the exact existing setup; conflicts are rejected. An uncertain database commit
retains the new material for owner-state inspection rather than deleting it.

For the explicitly approved local Platform ceiling admission, configure its
dedicated receipt identity/key in the existing signing-provider:

```sh
docker compose run --rm --no-deps init /app/adapters/setup-platform-ceiling-signing.mjs
docker compose up -d --no-deps --no-build --force-recreate signing-provider
```

This requires the current support image. It reuses the retained Platform API
transport certificate and enrolls its matching deployment-owned workload. Its
separate receipt key admits only the canonical runtime-ceiling profile. It grants
no user or runtime permissions and preserves existing material. Repetition
verifies the exact setup; conflicts fail, and uncertain commits retain material.

For initial Participant-owned runtime envelopes, the existing provider supports
one separately admitted envelope key and exact signing profile. After applying
the current migrations and building the support image, run:

```sh
docker compose run --rm --no-deps init /app/adapters/setup-participant-envelope-signing.mjs PARTICIPANT_ID PRIVACY_DOMAIN_ID
docker compose up -d --no-deps --no-build --force-recreate signing-provider
```

This reuses the provisioned Participant module service transport, verifies its
current credential and projects the same private transport for Participant
service's Linux user. It preserves all receipt keys/grants and creates no user
runtime grant. Existing differing material is rejected; repeating verifies the
retained setup. Configure the complete `PARTICIPANT_ENVELOPE_SIGNING_*` set in
Compose. Independent Participant approvals and signed activation remain required.

## Runtime and invitation recovery

The runtime proxy reads its TLS 1.3 and HTTP/2 configuration from
`deploy/local/runtime-envoy.yaml`. Before a runtime target is provisioned,
the Control Worker rejects target discovery and the proxy may log retries.
Successful TLS negotiation alone does not establish runtime activation.

The Control Worker health check verifies database availability and its schema;
it does not establish that a Participant or runtime has been provisioned.

Local data lives under `volumes/local/`. Startup does not import or delete
data from older installations.

When preserving Participant onboarding records, keep both the control database
and the persistent BFF sealing key mounted for the frontend. The database stores
encrypted invitations bound to the original candidate and proposing Platform
operator. Signing out clears the browser's copy. The authorized maker can sign
in again to recover the original request.

Older requests may lack stored invitation material. If recovery is unavailable,
do not substitute new links or extend an expired approval.

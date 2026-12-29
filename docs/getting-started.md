# Getting started

Use a clean Linux x86-64 development host with Docker Engine, BuildKit and
the Docker Compose plugin. The first image build needs access to registries.
Keep local credentials and test wallets off shared hosts.

## Before startup

From the root of the extracted source, inspect the configuration.

```sh
docker compose version
docker compose config --quiet
docker compose config --services
docker compose ps -a
```

Check the network, image names, loopback ports and data directory in the
[local setup guide](../deploy/local/README.md#prepare-the-external-network).
If another project uses those resources, choose a clean host. Changing the
project name alone leaves shared image tags, ports and an external network.

## Start and verify

Run `sh deploy/local/up.sh` once the host is ready. It builds in dependency
order. Use `docker compose ps -a` to distinguish the four completed jobs
from the long-running services. Inspect the [startup checks](../deploy/local/README.md#check-startup)
before opening [Admin Web](http://localhost:8080).

Follow [onboarding](../deploy/local/onboarding.md) from the beginning on a
fresh installation. Keep the same storage between steps. The setup ends with
an active member. Continue with [access configuration](user-guide/README.md)
for protected requests. Use [troubleshooting](user-guide/troubleshooting.md)
if a step times out.

## What a first installation establishes

| Checkpoint      | Expected observation                                                                          | Still to verify                              |
| --------------- | --------------------------------------------------------------------------------------------- | -------------------------------------------- |
| Source and host | Selected revision, free network and ports, validated Compose file                             | Build and data compatibility                 |
| Startup         | `init`, `control-migrate`, `fact-migrate` and `candidate-index-migrate` complete successfully | Access to each service and its consumers     |
| Console         | The sign-in page loads and the expected issuer is used                                        | Enrollment, confirmation and authority       |
| Platform        | The two operators confirm the same installation and Foundation is active                      | Participant membership and module activation |
| Participant     | Both administrators and the invited member are active in the chosen domain                    | Wallet, role, policy and target readiness    |

Use the [local module instructions](../deploy/local/onboarding.md#prepare-the-module-catalog) for the installation you just created. The `normal-events` profile contains 13 modules. The `privacy-explorer` profile includes additional dependencies. It does not configure an Explorer listener on its own.

## Complete a first workflow

### Confirm application prerequisites

Before authoring a policy, verify the configuration needed by the selected application path. Workspace startup and human sign-in do not establish that modules, workload credentials or runtime permissions are ready.

| Prerequisite        | What to confirm                                                                                                                                     | If it is missing                                                                                                                                                   |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Modules             | The required releases and their dependencies are registered, installed and active, with current enabled bindings in the intended privacy workspace. | Follow [module setup and activation](operations/modules.md), starting with the publisher's exact release bundle and the deployment catalogue.                      |
| Workload identity   | The intended workload has a current, unexpired credential for the selected runtime.                                                                 | Use the supported workload and [certificate lifecycle](operations/certificates.md) process. Human authenticator verification does not renew a workload credential. |
| Workload authority  | Current role assignments and authority envelopes cover the intended capability and privacy workspace.                                               | Complete the governed access workflow. A selectable workload does not itself prove permission.                                                                     |
| Contract and target | The synthetic ABI, contract address, test network and runtime binding describe the same deployment.                                                 | Complete the contract and network configuration before using those references in a policy.                                                                         |
| Independent review  | Requester and reviewer have separate accounts and the required authority and authenticators.                                                        | Complete their supported account and access setup before submitting a change.                                                                                      |

Use the [console guide](user-guide/README.md) to inspect authorized records and complete setup. Retain the first failed step and its safe error reference. Do not seed module, approval or credential records directly in a database to make the workflow proceed.

### Run the policy journey

Follow the [console guide](user-guide/README.md) for this sequence.

1. Import the test ABI and create the logical asset.
2. Register the deployed version on the intended test network. Allocate the method and verify the Participant binding and assignment.
3. Define a policy for one narrowly scoped operation.
4. Simulate an allowed input and a deliberately denied input.
5. Submit the selected version for independent review.
6. Publish the approved version and inspect target activation.
7. Test the governed endpoint with the intended application identity.

Simulation, approval, release submission and runtime activation are different results. Record each separately. Do not use an unrestricted node endpoint to turn a denied governed request into a successful test.

## Stop and resume

Check for pending operations and save their references first. From this installation’s project directory, `docker compose down` stops the project. The external network and [persistent data](../deploy/local/README.md#persistent-data) remain. Keep the exact configuration and images.

To resume with the existing images and storage, verify the external network and project, then run the following from the same directory.

```sh
docker compose config --quiet
docker compose up -d --no-build
docker compose ps -a
```

Check the jobs and service health again. Compare the active installation, credentials, provider qualification, signed publications and policy generation before resuming a protected request. See the [restart note for PTV installations](../deploy/local/README.md#provisioned-ptv-installations).

### Recover an interrupted setup

Preserve the original volumes and inspect the first failed job. A timeout during a write leaves its outcome uncertain. Check the owner’s record before recreating a resource or repeating an approval. If schema or installation identities disagree, stop and review [compatibility](releases/compatibility.md). Do not start a new installation over existing state.

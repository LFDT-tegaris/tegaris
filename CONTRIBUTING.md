# Contributing to Tegaris

Start with the [project licenses](LICENSING.md) before submitting code.
Use the [security guide](SECURITY.md) for suspected vulnerabilities.

## Find the owner of a change

| Area                                                      | Starting point                                                                                                                     |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Browser and backend for frontend                          | [Admin Web](apps/admin-web/README.md)                                                                                              |
| Identity, Participant administration and policy authoring | [Identity](services/identity-service/), [Participant](services/participant-service/), [module registry](services/module-registry/) |
| Publication and installation                              | [Control API](services/control-api/), [Fleet](services/fleet-controller/)                                                          |
| Protected requests and transaction visibility             | [Runtime](services/runtime-agent/), [Broker](services/broker/), [Multi-RPC](services/multi-rpc/), [Fact](services/fact-service/)   |
| Shared contracts                                          | [Schemas](schemas/), [protocol definitions](proto/), [Rust crates](crates/), [TypeScript packages](packages/)                      |

To run the application locally, start with [Docker setup](deploy/local/README.md).
For host development, use a Git checkout with the versions in
[package.json](package.json) and [rust-toolchain.toml](rust-toolchain.toml).
The reference development environment uses Ubuntu 24.04, Node.js 24.19.0, pnpm 11.20.0
and Rust 1.98.0. The project wrapper uses Bash and a systemd user session.
Host commands such as installation, linting and contract generation run
without Docker. If Node is outside your shell search path, set
`OPENPC_NODE_BIN` to the absolute path of the pinned Node executable.
For commands that use containers, select a Docker workload profile or pass
`--external-memory-gib` to the wrapper. Nested commands
share the parent workload’s resource limits and Docker checks.

## Install dependencies and check a change

Read the [trace prerequisites](policies/modules/README.md#private-trace-qualification) before running full test suites. Service builds and the local installation use the supplied manifests.

Run commands from the repository root. The workspace and contract tools
have separate dependency installations.

```sh
pnpm install --frozen-lockfile --ignore-scripts --strict-peer-dependencies
```

This installs the dependencies for the [JavaScript source checks](docs/development/testing.md#check-the-source-tree). For Rust development, also run `cargo fetch --locked`.

The [resource wrapper](scripts/maintenance/run-bounded.sh) checks free space on its scratch filesystem before starting a command. The default focused profile requires 60 GiB free, including a 50 GiB reserve. Larger jobs can require more. The direct installation commands above do not use this wrapper.

Choose checks that cover the files you touched. These commands check formatting,
lint the workspace and run package checks.

```sh
pnpm run format
pnpm run lint
pnpm run check
bash scripts/maintenance/run-project.sh -- cargo fmt --all -- --check
```

The [compact installer](migrations/postgres/compact-v1/README.md) uses a
packaged schema. For migration generation, use a disposable checkout with
the complete migration history and Explorer journals.

The [contract tools](scripts/contracts/) run from the repository root.
Use `pnpm run generate` for the public API contracts and security kernel.
It leaves the checked-in [module registry outputs](policies/modules/README.md)
intact. Regenerating those outputs requires the authenticated C17 package.

On Linux x86-64, install the isolated AsyncAPI CLI and pinned Protobuf tools
before checking contracts. Choose an absolute scratch directory outside
both the checkout and `/tmp`. The generator checks the resolved path,
including symlinks. The check regenerates files in the working tree.

```sh
export OPENPC_PNC_TMP_ROOT="$HOME/.cache/openpc/contracts"
export OPENPC_C17_TOOLCHAIN_BIN="$PWD/.openpc-toolchain/bin"
pnpm run contracts:install
bash scripts/maintenance/run-project.sh -- bash scripts/ci/install-contract-toolchain.sh "$OPENPC_C17_TOOLCHAIN_BIN"
pnpm run contracts:check
```

Keep the [conformance fixtures](tests/conformance/bootstrap/) with their tests.
Change the source definition and regenerate its outputs together. Review
the consumers of any changed schema or serialized field.

## Verify a contribution

Run the [source checks](docs/development/testing.md#check-the-source-tree)
from the repository root. Select [focused tests](tests/README.md) for the
affected components and record the results with the revision you tested.

Full policy and native trace checks require the
[private trace datasets](policies/modules/README.md#private-trace-qualification).
To verify the original delivery, follow the
[source qualification instructions](docs/source-distribution.md) before
running `pnpm run test:c17`.

## DCO sign-off

Only submit work you have the right to contribute. Each commit must include your own sign-off under the [Developer Certificate of Origin](https://developercertificate.org/):

```sh
git commit -s
```

A sign-off certifies the contribution's origin. It is different from a cryptographic commit signature. Do not add another person's sign-off.

Code and examples, including samples in documentation, use the [Apache License 2.0](LICENSE). Retain existing copyright and third-party notices.

Documentation and community prose use [CC-BY-4.0](LICENSES/CC-BY-4.0.txt), consistent with the [LFDT Labs charter](https://github.com/LF-Decentralized-Trust-labs/governance/blob/main/lf-decentralized-trust-labs_Charter.pdf). See [licensing](LICENSES/README.md) for scope and third-party notices.

## Prepare a review

Open an issue for a substantial change and link it in the pull request. A committer other than the author must review the change. Involve a reviewer familiar with any affected security, privacy, migration or contract boundary. Include denial and recovery tests where those boundaries change.

Keep each change focused. Explain the user-visible effect, list the checks
you ran and describe any skipped checks. For authorization changes, distinguish
approval, Runtime installation and the result of a protected request.
For UI changes, include a redacted screenshot when it helps explain the change.

Review the staged diff for generated local data, private paths and credentials.
Keep local environment files, wallet material, database contents and private
test evidence out of the change. Before sharing a source archive, review the
[distribution checklist](docs/source-distribution.md).

## Proposing a release change

Follow the [code of conduct](CODE_OF_CONDUCT.md). Use the [proposal guide](docs/development/proposals.md) to agree on a
concrete outcome before changing stored data, policy behavior or interfaces.
Follow [project governance](GOVERNANCE.md) for upstream decisions. Contributors
must confirm their own right to contribute and supply their own sign-offs.
The snapshot import does not supply missing author sign-offs.

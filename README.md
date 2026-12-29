# Tegaris Application Layer Privacy

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/tegaris-logo-light.svg">
  <img src="docs/assets/brand/tegaris-logo-primary.svg" width="256" height="56" alt="Tegaris">
</picture>

Tegaris applies access and disclosure policies to applications on shared EVM networks. It connects participant identity, contract permissions, policy review and runtime enforcement in one administration console.

Platform operators make contracts available to organizations called Participants. Each Participant manages its own users, wallets and permissions. An application then calls a protected endpoint to use the access it was granted.

Tegaris is an [LF Decentralized Trust Lab](https://lf-decentralized-trust-labs.github.io/labs/approved/tegaris.html), initially contributed by Zeeve.

> **Tegaris v0.10.0 · Source release for fresh installations**
>
> Start with an empty database. Read the [release notes](docs/releases/v0.10.0.md) and [compatibility limits](docs/releases/compatibility.md) before installation.

## What you can work on

- Organizations, users, workloads and scoped access.
- Contract and ABI registration, network bindings and method policies.
- Policy authoring, simulation, independent review and release management.
- Governed RPC requests and participant-scoped data disclosure.
- Runtime status, decision history and operational evidence.

## Get started

**Getting started?** Start with [ONBOARDING.md](ONBOARDING.md) for the first workspace, expected results and the boundary between initial checks and application testing.

**Building an integration?** Use the [integration guide](docs/development/integration.md) and [interface reference](docs/reference/interfaces.md), including the published schemas and their coverage limits.

**Exploring without a deployment?** Follow the [institutional payments demo](docs/demo.md) with two banks and a simulated observer. The guide describes the original interactive demo and provides [sample records](docs/examples/demo-data.json) for offline use.

On a dedicated Linux x86-64 host, check the [local setup requirements](docs/getting-started.md) first. The installer builds the images, prepares the external network and creates local state. From the source root, run the following commands once those resources are free.

```sh
docker compose config --quiet
sh deploy/local/up.sh
docker compose ps -a
```

Check the [four startup jobs and running services](deploy/local/README.md#check-startup). Open [Admin Web](http://localhost:8080) and follow [standalone onboarding](deploy/local/onboarding.md). Two independent operators approve the initial Platform configuration. Keep the data directory with this installation. Some service names and configuration keys retain the name OpenPC.

## How it fits

```mermaid
flowchart LR
    A[Application and workload identity] --> T[Tegaris governed endpoint]
    T --> P[Identity, policy and disclosure controls]
    P --> N[Configured EVM node]
    C[Administration console] --> G[Configuration, review and activation]
    G --> P
    P --> E[Decision and operation evidence]
```

Tegaris governs the configured application interface. Direct access to a node or database is a separate deployment boundary. Read the [architecture](docs/architecture.md) and [privacy model](docs/security/privacy-model.md) when defining that boundary for an institution.

## What the user sees

A Reader with access to `Counter.value()` can request that value through
`eth_call`. To read through a Gateway that calls another contract, the
interaction profile must cover the downstream calls as well. A signed write
uses a separate authorization path.

For a private submission, the recorded audience and each viewer’s current
permissions govern transaction and receipt disclosure. Historical logs and
live subscriptions have their own rules. These controls apply at Tegaris
endpoints. Anyone able to reach a public blockchain directly can still
observe public data.

## Documentation

| Audience               | Start here                                                                              |
| ---------------------- | --------------------------------------------------------------------------------------- |
| Administrators         | [Console guide](docs/user-guide/README.md)                                              |
| Application developers | [Integration guide](docs/development/integration.md)                                    |
| Contributors           | [Development guide](docs/development/README.md)                                         |
| API consumers          | [API contracts](docs/reference/interfaces.md)                                           |
| Security reviewers     | [Security policy](SECURITY.md) and [privacy boundaries](docs/security/privacy-model.md) |
| Operators              | [Local deployment](deploy/local/README.md) and [operations](docs/operations/README.md)  |
| Release reviewers      | [Release process](RELEASE.md) and [change log](CHANGELOG.md)                            |

## Contribute

Bug reports, documentation improvements, tests and code contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Contributions require DCO sign-off.

Project contacts are listed in [MAINTAINERS.md](MAINTAINERS.md). Decisions and review responsibilities are described in [GOVERNANCE.md](GOVERNANCE.md).

For questions and bug reports, see [SUPPORT.md](SUPPORT.md). The [architecture overview](docs/architecture.md) explains how the application, console and governed endpoints fit together.

See the [contribution priorities](CONTRIBUTION_PROPOSAL.md) for useful starting points. If you use Tegaris in a project and can share that publicly, add it to [ADOPTERS.md](ADOPTERS.md).

## Test your integration

Application and platform teams can use the [validation guide](docs/evaluation/README.md) to assess a defined workflow with synthetic data. It covers architecture boundaries, reproducible setup, allowed and denied behavior, recovery and operational evidence.

Start with the [documentation index](docs/README.md). Operators should also read [operations and recovery](docs/operations/README.md). Developers should use the [interface reference](docs/reference/interfaces.md) to distinguish administrative session APIs from workload/runtime interfaces.

## License and attribution

Tegaris code and examples use the [Apache License 2.0](LICENSE). Documentation and community prose use [CC BY 4.0](LICENSES/CC-BY-4.0.txt). See [licensing](LICENSING.md) for scope and [provenance and notices](LICENSES/README.md) for attribution and third-party terms.

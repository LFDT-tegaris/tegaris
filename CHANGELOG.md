# Change log

## v0.10.0 (proposed source prerelease)

### Administration and access

- Admin Web supports Participant onboarding, contract and ABI registration, method allocation and scoped role assignments.
- READ and WRITE policies control access to individual contract methods. Contract interaction grants govern nested calls.
- Private transaction visibility controls access to transaction details and receipts. Event policies cover historical logs and live subscriptions.
- The optional Privacy Explorer module profile requires separate listener configuration.

### Installation and compatibility

- Use fresh storage for the [compact PostgreSQL installer](migrations/postgres/compact-v1/README.md). Existing database upgrades are unsupported. See the [migration differences](docs/releases/compatibility.md).
- The installer and database verify the distributed configuration schema and five named profiles against pinned digests.
- The module toolchain lock no longer contains workstation paths. Keep the original lock with any earlier installation.

### Distribution

- The [source checks](docs/development/testing.md#check-the-source-tree) cover documentation, migrations, generated files and Compose configuration.
- Historical scanner evidence and private trace datasets are excluded. The recovery and capacity profiles retain their signatures.
- Package metadata and bundled notices follow the [project licensing model](LICENSING.md). The transaction parsing example uses synthetic data.

See the [release notes](docs/releases/v0.10.0.md) for installation instructions and limits.

## v0.9.0 (untagged baseline)

The [original change log](https://github.com/LFDT-tegaris/tegaris/blob/582b232d470f044d69440f2b99c722c736d08bc8/CHANGELOG.md) and [preparation notes](docs/releases/v0.9.0.md) describe the earlier console, runtime and hosted demo.

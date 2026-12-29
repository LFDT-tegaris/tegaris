# Provenance and notices

The starting point is [LFDT Tegaris at 582b232d](https://github.com/LFDT-tegaris/tegaris/tree/582b232d470f044d69440f2b99c722c736d08bc8).
Its [licensing guide](https://github.com/LFDT-tegaris/tegaris/blob/582b232d470f044d69440f2b99c722c736d08bc8/LICENSES/README.md)
identifies [Apache 2.0](../LICENSE) for project code and examples, and
[CC BY 4.0](CC-BY-4.0.txt) for covered prose and community documents.
File-specific notices continue to apply.

Tegaris contributors authored the upstream material. Tegaris v0.10.0 retains
their governance, maintainers, conduct and adoption documents, contribution
templates, brand images and license texts. It replaces the implementation
with the standalone application and revises the guides, release procedure and
support information for local evaluation. The updated guides adapt the original diagrams, reference scenarios, examples and operational procedures. The [synthetic payments dataset](../docs/examples/demo-data.json) comes from that same source. The [change log](../CHANGELOG.md)
describes the differences.

## Bundled material

- The [Manrope font](../apps/admin-web/public/brand/Manrope.ttf) comes with its [SIL Open Font License 1.1](../apps/admin-web/public/brand/Manrope-LICENSE.txt). Keep the font and notice together.
- The generated [Control API client](../generated/typescript/openapi/) and [Privacy Explorer client](../packages/api-client/generated/privacy-explorer/) include Hey API client code. The [Hey API MIT notice](Hey-API-MIT.txt) accompanies both copies.
- The [documentation artwork](../docs/assets/brand/) and [Admin Web artwork](../apps/admin-web/public/brand/) identify Tegaris. Check the project’s brand usage terms before reusing the marks.

See [Tegaris licensing](../LICENSING.md) for the scope of the project licenses. Review source archives, binaries and container images separately.

## Collect dependency information

Use the pinned toolchain and install dependencies from the lockfile as described in
[contributor setup](../CONTRIBUTING.md). From the repository root, run the inventory commands.

```sh
pnpm run licenses
pnpm run sbom
```

Use the explicit `run` form because [pnpm built-in commands](https://pnpm.io/cli/run) take precedence over same-named package scripts.

Use the [project wrapper](../scripts/maintenance/run-project.sh) and the pinned build tools described in [contributor setup](../CONTRIBUTING.md). Keep the resulting reports in private storage pending review.

`pnpm run licenses` writes the resolved Node.js license inventory to
`artifacts/i01/licenses-pnpm.json` and Cargo package metadata to
`artifacts/i01/cargo-metadata.json`. Review the package versions, declared license
expressions and missing metadata. Cargo metadata identifies resolved packages. It
does not collect every package's license text or notice file. The outputs can
contain local filesystem paths, so review them before sharing. Generated inventory
files are ignored by Git.

`pnpm run sbom` writes `artifacts/i01/sbom-input-index.json`. This file records SHA-256
digests of the workspace Cargo and pnpm lockfiles, the root package manifest and the contract manifest. It identifies inputs for later inventory work. It is not a release SBOM
and does not enumerate the components included in a binary or container image.

The [AsyncAPI validator](../scripts/contracts/asyncapi-cli/package.json) and [Event reader](../scripts/operations/event-reader/package.json) have separate lockfiles. Check their dependencies separately if distributing either tool with its installed packages.

For a source-only release, review the exact tracked files, copied source and
assets, and include their required license and notice files. Dependency lockfiles
identify build inputs. They do not make downloaded dependencies part of the source
archive. Record any vendored dependencies as distributed source.

For official binaries or container images, generate the SPDX or CycloneDX SBOM
from the actual build and distribution contents. Account for bundled libraries,
base images, copied source, fonts and other assets as applicable. Collect their
required license and notice files and link the resulting inventory to the source
revision and artifact digest.
Keep contribution-rights and redistribution review separate from the automated
inventory. The release record should identify who reviewed the contributions and the contents of the archive.

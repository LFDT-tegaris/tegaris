# Module contracts

The checked-in module contracts describe the registry, installation dependencies,
policy interfaces and conformance cases used by Tegaris. Start with
[`module-registry.json`](generated/module-registry.json) to find a module and its
manifest. The registry contains 33 modules and their deterministic installation
order. Dependencies must remain acyclic.

## Find the contract you need

| File                                           | Purpose                                                                         |
| ---------------------------------------------- | ------------------------------------------------------------------------------- |
| `generated/manifests/`                         | A manifest for each module, including its identity, interfaces and dependencies |
| `generated/module-registry.json`               | Registry entries, manifest digests, dependency edges and installation order     |
| `generated/module-manifest.schema.json`        | Canonical manifest schema                                                       |
| `generated/module-manifest.compat.schema.json` | Schema projection used by the current validator                                 |
| `generated/module-contract-catalog.json`       | Shared types, states, operations, errors, events and configuration              |
| `generated/module-traceability.jsonl`          | Links between module requirements and verification obligations                  |
| `generated/module-conformance-fixtures.json`   | Positive cases and negative profiles for contract verification                  |
| `generated/generated-source-index.json`        | File commitments checked against the included snapshot                          |

A matching manifest digest establishes the expected contract bytes. It does not
establish that a deployed service implements every obligation or that a policy
has been approved and activated.

For deployment preparation and the human registration/install/activation sequence,
read the [module operations guide](../../docs/operations/modules.md). It separates
the checked-in contract snapshot from a signed release and current enabled bindings.

## Read the module definitions

The following definitions are included with the generated contracts. They describe the constraints that apply when selecting and using modules.

- [Dependency resolution](generated/dependency-resolution.md)
- [Module lifecycle](generated/module-lifecycle.md)
- [Delegated Participant governance](generated/delegated-participant-governance.md)
- [Policy composition](generated/policy-composition.md)
- [Simulator and simulation guard](generated/simulator-and-simulation-guard.md)

The registry describes all 33 modules. A local installation selects a subset through a [package profile](../../deploy/local/module-package-profile.ts). A signed package must match the dependencies and installation for which it was prepared.

## Generating contracts

Local packaging reads the checked-in [generated files](generated/). The
[module generator](../../services/module-registry/scripts/generate-module-contracts.mjs)
also needs the original authenticated C17 package. It verifies the module
specifications, source catalog, decisions and scope limits against pinned digests.
The generator also reads the [Explorer definition](product/privacy-explorer.json)
to produce its manifest and register it in Rust and TypeScript.
The delivery receipt and manifest alone cannot supply those inputs.

The source archive includes the runtime manifests and schemas needed to build the services.

## Private trace qualification

Two datasets contain original requirement text and are excluded from
the release. The native trace owner and policy conformance checks require
these datasets, including when selected by a workspace test run. In a
separate private checkout with the workspace dependencies installed and
the authenticated package available, set `OPENPC_C17_PACKAGE_ROOT` to the
absolute path of the unpacked package containing `SPECIFICATIONS/MODULES`.
Reconstruct both files before running those checks.

```sh
pnpm --filter @openpc/module-registry run generate
git diff --exit-code
```

The generator materializes `module-trace-authority-catalog.json` and
`module-trace-semantic-corpus.jsonl` in the generated directory. Keep them
out of version control and distribution archives. If any tracked output
changes, stop and check the source revision and inputs. Verify the complete
output against the authenticated source.

```sh
pnpm --filter @openpc/module-registry run generate:check
```

After an approved change to the generator or its inputs, use
`pnpm --filter @openpc/module-registry run generate` and review the generated
diff, including manifests and digests. Do not edit individual outputs by hand.

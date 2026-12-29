# Development

Start with the [workspace guide](../../CONTRIBUTING.md) for pinned versions,
permissions and dependency installation. Use [integration boundaries](integration.md)
to locate the affected caller and service. For a behavior change, outline
the [proposal](proposals.md) and select [checks](testing.md) before editing.

The user-facing frontend is in [apps/admin-web](../../apps/admin-web/).
Use the root Compose service for the normal local route. Keep optional pilot
configuration separate. Most developer commands expect a checkout at the
repository root. Build outputs, credentials and operational evidence belong
outside the source archive.

## Repository layout

| Path                              | Responsibility                                  | Typical change                                               |
| --------------------------------- | ----------------------------------------------- | ------------------------------------------------------------ |
| `apps/admin-web`                  | Console and BFF integration                     | Forms, directories, session-aware workflows and presentation |
| `services`                        | TypeScript services and Rust runtime components | Authoritative behavior, persistence and request handling     |
| `crates`                          | Shared Rust libraries                           | Domain types, validation and runtime policy logic            |
| `packages`                        | Shared TypeScript libraries                     | Contracts, security primitives and UI support                |
| `schemas`, `proto`                | Public/service contracts                        | Interface definitions and validation requirements            |
| `generated`                       | Generated projections                           | Outputs updated through the owning generators                |
| `migrations`                      | Database changes                                | New migrations through the owning subsystem                  |
| `tests`                           | Behavioral and operational verification         | Allowed/denied, integration, browser and recovery cases      |
| `deploy`, `containers`, `scripts` | Packaging and operations                        | Reproducible builds, setup and supported lifecycle commands  |

## Work on one behavior

Write down the actor, context, input, expected result and forbidden effect. Locate the owning service before changing its callers. A console-only workaround cannot fix an authorization defect in a backend owner.

For an isolated correction, use focused tests first. For a cross-service change, identify every affected consumer, persistence boundary and recovery path. Keep the original failure as a regression case.

Do not mix unrelated refactoring into a behavior change. Preserve applied migrations, existing signed bytes and retained test environments unless the supported change process explicitly replaces them.

## Package-level checks

Follow [contributor setup](../../CONTRIBUTING.md) for the pinned tools and locked dependencies. From the repository root, check the console package with the following command.

```sh
pnpm --filter @openpc/admin-web run check
```

The console package checks TypeScript without emitting JavaScript. Its `format` script writes files. For a read-only Markdown formatting check, select the changed files explicitly.

```sh
pnpm exec prettier --check README.md docs/README.md
python3 scripts/docs/check-docs.py
```

Inspect the selected package’s scripts before running a wider command. The [testing guide](testing.md) distinguishes portable checks, private inputs and application verification.

## Change an interface

1. Identify the owning schema and all consumers.
2. Describe compatibility, including required fields, enums, errors and authority semantics.
3. Update the schema and implementation together.
4. Run the appropriate generation and validation scripts from [package.json](../../package.json).
5. Review generated changes and test existing consumers as well as new requests.
6. Update the [interface reference](../reference/interfaces.md), examples and release notes.

### Generate public contracts

The [contract tools](../../scripts/contracts/) run from the repository root.
Use `pnpm run generate` for the public API contracts and security kernel.
It leaves the checked-in [module registry outputs](../../policies/modules/README.md)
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

Check the resulting manifest and diff. A new generation of the HTTP contracts cannot stand in for rebuilding a signed module release. The [module guide](../operations/modules.md) explains how the deployed package differs from a generated schema.

## Change persistence

Identify the schema and migration owner. Generate a new migration through that owner's process. Do not edit already-applied SQL to make a test pass.

Verify clean initialization. Before proposing an upgrade path, also verify a populated upgrade against a representative copy. See the [current upgrade limits](../releases/compatibility.md). Include failure/restart cases if the migration spans multiple steps or depends on external material. A successful empty-database migration is insufficient evidence for a retained deployment.

Keep original operation identity and durable outcomes intact. Recovery code should reconcile incomplete effects rather than silently issue a new business intent.

## Change the console

Follow the existing components, design tokens and framework conventions. Read the documentation bundled with the installed framework before relying on behavior from another version.

Test loading, empty, invalid, denied, unavailable and stale-response states, not only successful submission. Preserve the link between selected organization, actor, resource and pending request. Check keyboard focus, labels, narrow screens and long identifiers in a rendered browser.

Use task-oriented wording. Explain what the user can do next without exposing private infrastructure, development milestones or implementation diaries. Keep technical details when users need them to identify a resource or make a decision.

### Adapt reusable components

Treat a reused component as part of the console. Match the surrounding typography, spacing, borders, icons and interaction patterns before introducing it into a workflow. Use the color and surface tokens in [the console stylesheet](../../apps/admin-web/app/styles.css), checking the variants supported by the selected theme. Avoid component-specific color palettes and hard-coded text colors that lose contrast when the theme changes.

Keep presentation separate from authority. A new menu, form section or navigation component must preserve the existing actor, organization, session and request ownership. Disable protected actions until their prerequisites are known. Switching context must clear stale results and prevent an earlier request from updating the new workspace.

| Component           | Expected behavior                                                                                                                                                                                                                                         |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Form sections       | Group related inputs with visible labels and appropriate `fieldset`/`legend` semantics. Explain required values and place errors beside the affected fields.                                                                                              |
| Accordions          | Keep the information needed for the next decision visible. Collapse optional detail only. Use a shared disclosure pattern with a clear heading, expanded state, keyboard operation and visible focus. Preserve entered values when a section closes.      |
| Navigation          | Use links for destinations and buttons for actions. Make the current location clear in text or shape as well as color. Preserve the workspace shell during ordinary navigation while showing any required loading or verification state where it applies. |
| Menus               | Support keyboard entry, movement and dismissal. Return focus to the trigger after dismissal, and keep the menu within the viewport at narrow widths.                                                                                                      |
| Status and progress | Distinguish submission, a recorded operation and a confirmed effect. Derive status from authoritative readback. Do not invent progress percentages or success while a result is still uncertain.                                                          |
| Reference values    | Wrap long identifiers or provide an accessible full-value view. Label copy actions and announce their result. Clear old copy feedback when the value or workspace changes.                                                                                |

### Review visible states

Inspect the component in its actual workflow with synthetic data. Include populated, empty, loading, invalid, denied and unavailable states, and any pending or uncertain outcome. Check both themes, long names and identifiers, a narrow phone viewport and a desktop layout. Content and controls must remain usable without horizontal page scrolling.

Complete the workflow with the keyboard, including any opened menu or accordion. Check focus visibility and order, accessible names, error announcements and focus after a dialog closes. Preserve the user's input on recoverable errors. Provide a clear next action without exposing private diagnostics.

For review, include the affected rendered states, viewport sizes, keyboard checks and actual workflow results. Component tests and screenshots support this evidence. They do not replace authenticated browser checks for changed session or authorization behavior. State which checks remain unrun.

## Contribute a reviewable change

Explain the problem, resulting behavior, tests performed and remaining limits. Include exact commands or scenario references sufficient for another contributor to reproduce the evidence. Do not turn test counts into a claim of complete product acceptance.

Use synthetic data and your own DCO sign-off. Follow [CONTRIBUTING.md](../../CONTRIBUTING.md), and use a [proposal](proposals.md) for material changes to interfaces, identity, privacy, storage or deployment.

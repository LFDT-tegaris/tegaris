# Tegaris Admin Web

## Root Compose deployment

Follow the [local setup guide](../../deploy/local/README.md). The gateway
serves the UI at <http://localhost:8080/> and forwards `/api/v1/ui/` to the
same `admin-web` service on port 8090. The gateway calls this cluster
`admin_web`. No pilot override is required.

## Separate pilot deployment

The pilot uses `/new-ui` and requires the root `admin-web:8090` service
for the UI APIs. The pilot gateway routes other pages to that service too.
Confirm both destinations are available before applying the override.

The pilot uses `openpc-dev/admin-web:pilot` so building it cannot replace
the root image configured for `/`.

Use Node 24.19.0 and pnpm 11.20.0 via nvm/corepack. From the repository
root, build the pilot image with Docker.

```sh
docker compose -p openpc-admin-web-pilot -f apps/admin-web/compose.same-origin.yaml build
```

The pilot joins the existing `openpc-local_default` network. Only one
frontend can use the `openpc-pilot-ui` gateway alias at a time. Stop any
previous pilot using that alias before starting this one.

```sh
docker compose -p openpc-admin-web-pilot -f apps/admin-web/compose.same-origin.yaml up -d --no-build
```

### Pilot gateway

The separate Compose file starts only the frontend. The override mounts
`apps/admin-web/gateway.yaml` in the gateway. For an existing pilot
installation, set `PILOT_COMPOSE_ENV` and `PILOT_PINNED_COMPOSE` to the paths of the installation’s saved environment file and pinned Compose file. Append the gateway override last. Only use this example for an existing `openpc-local` pilot with both files.

```sh
docker compose -p openpc-local --env-file "$PILOT_COMPOSE_ENV" \
  -f compose.yaml -f "$PILOT_PINNED_COMPOSE" \
  -f apps/admin-web/gateway.override.yaml --profile '*' up -d --no-build
```

Prevent inherited service variables from overriding those pins. A mismatched
environment can invalidate retained Identity and provider authorization.
Check which gateway configuration is mounted after startup.

## Pilot provenance and verification

The original import came from pilot commit
`4c003dbc1053c6e5444a8dea200ad457c5153596`. The app uses contracts from
this repository. Preserve local volumes, browser state and signed operations
when changing deployments.

The original pilot checks covered logical contracts, bindings, independent
review, deployment intent and submission. Verify approval resumption, the
return from Event setup to a binding, ABI and method registration, draft
persistence and restored catalogue selections separately. A successful UI
operation alone does not confirm access through Runtime.

## Find the owner of a change

| Concern                                | Starting point                                                                                                                                         |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Routes and visible workspaces          | [App Router](app/), [shell](components/shell.tsx) and [navigation](components/navigation.ts)                                                           |
| Browser requests and server-side calls | [UI routes](app/api/v1/ui/) and [client helpers](lib/)                                                                                                 |
| Account and workspace                  | [Session and context](components/session-overview.tsx) and [authenticators](app/authenticators/)                                                       |
| Contracts                              | [Platform catalogue](app/platform/contracts/) and [Participant bindings](app/contracts/)                                                               |
| Review and execution                   | [Policy authoring](components/policy-authoring.tsx), [lifecycle](components/lifecycle-detail.tsx) and [interactions](components/interaction-maker.tsx) |
| Visual states                          | [Shared components](components/), [status badge](components/status-badge.tsx) and [styles](app/styles.css)                                             |

Read the [console guide](../../docs/user-guide/README.md) and [interface reference](../../docs/reference/interfaces.md) together. Distinguish the installed console under `/` from the optional pilot. Browser session handling belongs to the console. The service that owns a resource makes the authorization decision.

## Develop against a local evaluation

Install the locked workspace dependencies using [contributor setup](../../CONTRIBUTING.md). From the repository root, check the package and build it in an isolated checkout.

```sh
pnpm --filter @openpc/admin-web run check
pnpm --filter @openpc/admin-web run build
```

For a browser journey, use the normal Compose gateway. Keep the original origin, session cookie, identity provider and server routes together. Follow [onboarding](../../deploy/local/onboarding.md) to prepare separate Maker and Checker profiles. For a first change, inspect the original resource, prepare the proposed change and verify its scope in the other profile. Check the authoritative result after the Maker completes it. For policy work, verify target activation separately.

## Reuse the console interaction patterns

### Workspace entry

Read the selected actor and scope before loading protected records. When context changes, clear the previous selection, cancel obsolete reads and keep the new workspace’s loading state visible. Preserve a pending operation’s identity and direct the original owner to reconciliation.

### Loading, empty and error states

Use the outcome supplied by the service for each state.

| Owner outcome              | User-facing treatment                                                                                           |
| -------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Loading                    | Explain which workspace information is being read. Do not show an empty result while the read is pending.       |
| Authorized empty           | Show an empty state only when the owner confirms that the authorized result contains no records.                |
| Denied or hidden/not found | Preserve existence-hiding behavior. An opaque 404 uses neutral wording such as “Page not available.”            |
| Unavailable                | Explain that the read could not be completed. Do not describe the user as signed out without evidence.          |
| Ambiguous write            | Explain that the outcome is unconfirmed and direct the user to read the original operation before resubmitting. |

A support disclosure may contain the code and request reference from a validated
public problem response. Keep them out of the primary heading and introductory
copy. Do not pass exception stacks, credential values, deployment addresses or raw
service response bodies into the component.

Only offer a retry when the owning response permits it, or when retrying a failed
read is explicitly supported. Use the existing request owner and show its pending
state. A retry control must not silently create a new business intent or replace an
unresolved original operation.

### Disclosures and inspection panels

Keep the selected task and primary action visible. Put optional technical references in an accessible disclosure. Use a separate page or panel only when the user needs to inspect a distinct resource or act on it. Avoid nesting a second copy of the same record inside its details page.

Opening, closing or dismissing an inspection panel must not submit an operation,
clear a draft or change the selected actor. Preserve keyboard dismissal, focus
return and the existing first-invalid-field behavior. Test nested panels and a
closed panel containing an invalid required field when a change affects those
paths.

### Visual consistency

Use the theme variables in [`app/styles.css`](app/styles.css) for surfaces,
text, borders, actions and focus. Keep a clear page heading, a short task
introduction and a distinct primary action. Use task names in controls rather than
implementation terms such as authenticated request or authoritative state.

Preserve visible disabled states, labels and focus indicators. Check light and
dark palettes, reduced motion, narrow screens and long identifiers. Do not rely
on color alone to communicate success, denial or pending work. Changing a shared
selector requires inspection of the affected forms, menus, tables and dialogs,
not only the page on which the change was first noticed.

## Verify a UI change

Test the actor, context, request and durable result together. Include loading,
empty, invalid, denied, unavailable and stale-response states. For a mutation,
verify the original operation after a lost response before submitting again.

Use keyboard interaction and inspect narrow screens, long resource identifiers,
labels, validation messages and focus recovery. Automated accessibility checks
complement rendered inspection and assistive-technology testing. A passing
primitive-button test does not establish complete application accessibility.

For session changes, conceal obsolete context promptly, abort superseded reads
and restore useful controls after cancellation or expiry. Never display an old
organization's data while a new session is being verified. See the
[testing matrix](../../docs/development/testing.md#minimum-behavioral-matrix) and
[contribution guidance](../../CONTRIBUTING.md).

Keep public examples synthetic. Do not commit real account credentials, session
cookies, authenticator material, operational addresses or customer data.

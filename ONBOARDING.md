# Get started with Tegaris Application Layer Privacy

You can [follow a payment example](docs/demo.md) without running a service. To try the administrative workflow, use the local installation below. Read the [v0.10.0 scope](docs/releases/v0.10.0.md) and [licensing and attribution](LICENSING.md) first.

## 1. Choose the test boundary

Use a dedicated Linux x86-64 machine or VM with synthetic data. Record the source revision and keep its configuration, storage and signing material together. A clean installation starts with empty storage. Check the [database compatibility limits](docs/releases/compatibility.md) before considering existing data.

Tegaris governs configured application interfaces. Access to the underlying node or database must be considered separately. The [architecture guide](docs/architecture.md) explains the request path and trust boundaries.

## 2. Build and start the workspace

1. Read the [supported environment](docs/getting-started.md) and make sure the host is isolated.
2. Use the [Docker instructions](deploy/local/README.md) to initialize storage and check service health.
3. Follow the [operator guide](deploy/local/onboarding.md) for the five accounts, independent confirmations, module profile and invitations.
4. Continue with [access configuration](docs/user-guide/README.md) only after confirming the ordinary member is active.

## 3. Enter the console

Use a separate browser profile for each account. One operator proposes the Platform configuration and the other confirms the same intent. Keep each original invitation link in the custody of its intended recipient. Verify the two initial administrators have active membership in the same Participant and privacy domain. Confirm the selected modules are enabled before inviting the ordinary user.

A successful first session should show the right account and context. Confirm an accepted invitation and active membership independently. A new member still needs an assignment and wallet binding for a protected wallet request.

## 4. Run a defined first check

From the source root, check the documentation links locally. This command only checks documentation.

```sh
python3 scripts/docs/check-docs.py
```

For application testing, define one synthetic contract method, an intended permitted caller and a caller that must be denied. Follow the [integration guide](docs/development/integration.md) and record both results independently. An approval or successful activation does not prove the permitted request succeeded.

The [interface reference](docs/reference/interfaces.md) links to OpenAPI, event contracts and owning schemas. It identifies incomplete API coverage so an integration does not assume an undocumented endpoint or authentication model.

## 5. Record the result and stop safely

Record the revision, tool versions, synthetic input, expected and observed outcomes, and which steps passed, failed or were skipped. Follow the [stop and resume procedure](docs/getting-started.md#stop-and-resume) for this project. Keep the installation ID, original work references and secrets private.

## Continue according to your role

| Role                              | Next reference                                                                                                                |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Application developer             | [Integration](docs/development/integration.md) and [API contracts](docs/reference/interfaces.md)                              |
| Platform or operations engineer   | [Configuration](docs/reference/configuration.md) and [operations](docs/operations/README.md)                                  |
| Security or architecture reviewer | [Privacy model](docs/security/privacy-model.md) and [validation matrix](docs/evaluation/README.md)                            |
| Contributor                       | [Development](docs/development/README.md), [testing](docs/development/testing.md) and [contribution process](CONTRIBUTING.md) |

Use [SUPPORT.md](SUPPORT.md) for questions and reproducible issues. Report suspected vulnerabilities privately through [SECURITY.md](SECURITY.md).

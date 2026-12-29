# Tegaris foundation kustomization

The top-level `kustomization.yaml` lists no resources. The templates in
`base/` and the overlays are separate. Local validation can proceed without
production inputs.

Before release, use the accepted toolchain to verify configuration, image
identities, secret references, readiness and the affected migration and recovery
paths. Authenticate qualification inputs and resolve every required
`OPENPC_INPUT_*` binding. Production deployment requires explicit authorization.

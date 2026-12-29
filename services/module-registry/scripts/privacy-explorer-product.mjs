import { createHash } from 'node:crypto';

export function addPrivacyExplorerProduct(registry, definition, manifestTemplate) {
  const { moduleId, version, requiredModuleIds, featureModuleIds } = definition;
  const known = new Map(registry.modules.map((module) => [module.moduleId, module]));
  if (
    !/^pc\.[a-z0-9]+(?:[.-][a-z0-9]+)*$/u.test(moduleId) ||
    known.has(moduleId) ||
    version !== manifestTemplate.metadata.version ||
    !definition.displayName ||
    !definition.description ||
    !Array.isArray(requiredModuleIds) ||
    !requiredModuleIds.length ||
    new Set(requiredModuleIds).size !== requiredModuleIds.length
  ) {
    throw new Error('Invalid Privacy Explorer product module');
  }
  if (
    !featureModuleIds ||
    Object.entries(featureModuleIds).some(
      ([feature, members]) =>
        !/^[a-z][a-zA-Z]+$/u.test(feature) ||
        !Array.isArray(members) ||
        members.length === 0 ||
        new Set(members).size !== members.length ||
        members.some((id) => !known.has(id)),
    )
  ) {
    throw new Error('Invalid Privacy Explorer feature modules');
  }
  const dependencyClosure = new Set();
  function visitDependency(id, ancestors) {
    if (ancestors.has(id)) throw new Error('Cyclic Privacy Explorer product dependency');
    if (!known.has(id)) throw new Error(`Unknown Privacy Explorer product dependency: ${id}`);
    if (dependencyClosure.has(id)) return;
    const seen = new Set([...ancestors, id]);
    for (const edge of registry.edges) {
      if (edge.to === id) visitDependency(edge.from, seen);
    }
    dependencyClosure.add(id);
  }
  for (const provider of requiredModuleIds) visitDependency(provider, new Set([moduleId]));
  const providers = registry.installOrder.filter((id) => requiredModuleIds.includes(id));
  if (providers.length !== requiredModuleIds.length) {
    throw new Error('Privacy Explorer dependency missing from the install order');
  }

  const token = moduleId.replaceAll('.', '-');
  const manifest = structuredClone(manifestTemplate);
  const capabilityId = `urn:openpc:module-capability:${token}`;
  const edges = providers.map((from) => ({
    edgeId: `INSTALL-${from}-BEFORE-${moduleId}`,
    from,
    relation: 'REQUIRED_INSTALL_BEFORE',
    to: moduleId,
  }));
  const provided = {
    ...manifest.capabilities.provided[0],
    capabilityId,
    providerModuleId: moduleId,
    version,
  };
  const traceSetId = 'TS-MOD-DEPENDENCY';
  manifest.metadata = {
    ...manifest.metadata,
    id: moduleId,
    version,
    displayName: definition.displayName,
    description: definition.description,
  };
  manifest.capabilities.provided = [provided];
  manifest.capabilities.required = providers.map((providerModuleId) => {
    const provider = known.get(providerModuleId);
    return {
      capabilityId: provider.providedCapabilityIds[0],
      providerModuleId,
      traceSetId,
      version: provider.version,
    };
  });
  manifest.dependencies = edges.map((edge, index) => ({
    ...manifest.capabilities.required[index],
    edgeId: edge.edgeId,
    manifestDigest: `sha256:${known.get(edge.from).manifestSha256}`,
    moduleId: edge.from,
  }));
  manifest.configuration.schemaId = `urn:openpc:schema:module-config:${token}:v1`;
  manifest.dataOwnership.namespace = `urn:openpc:module-data:${token}`;
  for (const key of ['requiredTestIds', 'negativeTestIds']) {
    manifest.conformance[key] = manifest.conformance[key].map((test) =>
      test.replace(
        manifestTemplate.metadata.id.replaceAll('.', '-').toUpperCase(),
        token.toUpperCase(),
      ),
    );
  }

  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  const manifestPath = `manifests/${moduleId}.json`;
  const manifestSha256 = createHash('sha256').update(manifestBytes).digest('hex');
  const entry = {
    ...known.get(manifestTemplate.metadata.id),
    moduleId,
    version,
    manifestPath,
    manifestSha256,
    providedCapabilityIds: [capabilityId],
  };
  const result = {
    ...registry,
    modules: [...registry.modules, entry],
    installOrder: [...registry.installOrder, moduleId],
    edges: [...registry.edges, ...edges],
    moduleCount: registry.moduleCount + 1,
    dagNodeCount: registry.dagNodeCount + 1,
    dagEdgeCount: registry.dagEdgeCount + edges.length,
  };
  return { registry: result, manifest, manifestBytes, manifestPath, providers, featureModuleIds };
}

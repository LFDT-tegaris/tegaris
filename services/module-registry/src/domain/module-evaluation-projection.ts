import type { VerifiedModuleRelease } from './module-release.js';

export interface ModuleEvaluationNode {
  readonly release: VerifiedModuleRelease;
  readonly stored: { readonly state: string };
  readonly configuration: {
    readonly generation: string;
    readonly active: boolean;
    readonly activeManifest: Buffer | null;
  };
}

/** Shared transport to the native evaluator; it carries no artifact/credential bytes. */
export function moduleEvaluationProjection(nodes: readonly ModuleEvaluationNode[]) {
  return nodes.map(({ release, stored, configuration }) => ({
    moduleId: release.manifest.metadata.id,
    version: release.manifest.metadata.version,
    manifestDigest: `sha256:${release.manifestDigest.toString('hex')}`,
    configurationDigest: `sha256:${release.configurationDigest.toString('hex')}`,
    stackLockDigest: release.manifest.compatibility.stackLockDigest,
    state: stored.state,
    generation: configuration.generation,
    active: configuration.active,
    activeManifestDigest: configuration.activeManifest
      ? `sha256:${configuration.activeManifest.toString('hex')}`
      : null,
    capabilities: release.manifest.capabilities.provided.map(
      (capability) => capability.capabilityId,
    ),
    dependencies: release.manifest.dependencies.map((dependency) => ({
      moduleId: dependency.providerModuleId,
      version: dependency.version,
      manifestDigest: dependency.manifestDigest,
      capabilityId: dependency.capabilityId,
    })),
    conflicts: release.manifest.conflicts.moduleIds,
  }));
}

export type ModuleEvaluationProjection = ReturnType<typeof moduleEvaluationProjection>[number];

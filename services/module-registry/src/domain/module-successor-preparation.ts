import { moduleInventoryLimit } from './module-release-limits.js';
import {
  moduleSuccessorSchema,
  moduleSuccessorMembersSchema,
  type ModuleSuccessor,
} from '../module-successor-contract.js';
import { ContractError, moduleErrors } from './errors.js';
import { pcCbor1Digest } from './digest.js';
import {
  resolveDependencies,
  type ExactDependency,
  type ModuleNode,
} from './dependency-resolver.js';
import {
  moduleEvaluationProjection,
  type ModuleEvaluationNode,
} from './module-evaluation-projection.js';
import type { VerifiedModuleRelease } from './module-release.js';

export interface SuccessorSourceNode extends ModuleEvaluationNode {
  readonly stored: {
    readonly state: string;
    readonly moduleInstallationId: string;
    readonly moduleVersionId: string;
    readonly revision: string;
    readonly lifecycleOperationId?: string | null;
  };
  readonly configuration: ModuleEvaluationNode['configuration'] & {
    readonly configurationId: string;
  };
}

const tagged = (value: Buffer) => `sha256:${value.toString('hex')}`;
const order = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function closure(
  root: VerifiedModuleRelease,
  releases: ReadonlyMap<string, VerifiedModuleRelease>,
) {
  const nodes = new Map<string, ModuleNode>();
  const edges: ExactDependency[] = [];
  const queue = [root];
  while (queue.length > 0) {
    const release = queue.shift()!;
    const manifest = release.manifest;
    if (nodes.has(manifest.metadata.id)) continue;
    nodes.set(manifest.metadata.id, {
      moduleId: manifest.metadata.id,
      semanticVersion: manifest.metadata.version,
      manifestDigest: tagged(release.manifestDigest),
      capabilities: manifest.capabilities.provided.map((item) => item.capabilityId),
    });
    for (const dependency of manifest.dependencies) {
      const provider = releases.get(dependency.providerModuleId);
      if (!provider) throw new ContractError(moduleErrors.unavailableDependency);
      edges.push({
        edgeId: dependency.edgeId,
        consumerModuleId: manifest.metadata.id,
        providerModuleId: dependency.providerModuleId,
        capabilityId: dependency.capabilityId,
        semanticVersion: dependency.version,
        providerManifestDigest: dependency.manifestDigest,
      });
      queue.push(provider);
    }
  }
  return resolveDependencies([...nodes.values()], edges);
}

/** Pure preparation. Proposed enabled flags model the reviewed result and grant
 * no serving authority. Both input maps must originate in verified owner reads. */
export function describeModuleSuccessor(
  source: readonly SuccessorSourceNode[],
  memberInputs: ModuleSuccessor['members'],
  successors: ReadonlyMap<string, VerifiedModuleRelease>,
) {
  const memberDescriptors = moduleSuccessorMembersSchema.parse(memberInputs);
  const current = new Map(source.map((node) => [node.release.manifest.metadata.id, node]));
  if (
    current.size !== source.length ||
    source.length === 0 ||
    source.length > moduleInventoryLimit ||
    successors.size !== memberDescriptors.length
  )
    throw new ContractError(moduleErrors.incompatibleRelease);
  const proposed = new Map(current);
  const preparedMembers = memberDescriptors.map((member) => {
    const previous = current.get(member.moduleId);
    const next = successors.get(member.successorManifestDigest);
    if (
      !previous ||
      !next ||
      previous.stored.state !== 'ENABLED' ||
      !previous.configuration.active ||
      previous.stored.moduleInstallationId !==
        member.targetRef.slice('urn:openpc:resource:'.length) ||
      previous.stored.revision !== member.expectedRevision ||
      previous.configuration.generation !== member.currentGeneration ||
      previous.release.manifest.metadata.version !== member.currentVersion ||
      tagged(previous.release.manifestDigest) !== member.currentManifestDigest ||
      !previous.configuration.activeManifest?.equals(previous.release.manifestDigest) ||
      next.manifest.metadata.id !== member.moduleId ||
      next.manifest.metadata.version !== member.successorVersion ||
      tagged(next.manifestDigest) !== member.successorManifestDigest ||
      BigInt(member.currentGeneration) === 18446744073709551615n ||
      BigInt(member.expectedRevision) === 18446744073709551615n
    )
      throw new ContractError(moduleErrors.staleState);
    const generation = (BigInt(member.currentGeneration) + 1n).toString();
    proposed.set(member.moduleId, {
      stored: { ...previous.stored, revision: (BigInt(member.expectedRevision) + 1n).toString() },
      release: next,
      configuration: {
        ...previous.configuration,
        generation,
        active: true,
        activeManifest: next.manifestDigest,
      },
    });
    return { descriptor: member, previous, release: next, generation };
  });
  const orderedBefore = [...current.values()].sort((a, b) =>
    order(a.release.manifest.metadata.id, b.release.manifest.metadata.id),
  );
  const orderedAfter = [...proposed.values()].sort((a, b) =>
    order(a.release.manifest.metadata.id, b.release.manifest.metadata.id),
  );
  const before = moduleEvaluationProjection(orderedBefore);
  const after = moduleEvaluationProjection(orderedAfter);
  const bindings = (nodes: readonly SuccessorSourceNode[]) =>
    nodes.map((node) => ({
      moduleId: node.release.manifest.metadata.id,
      installationId: node.stored.moduleInstallationId,
      revision: node.stored.revision,
    }));
  const sourceBindings = bindings(orderedBefore);
  const sourceDigest = `sha256:${pcCbor1Digest({ modules: before, bindings: sourceBindings })}`;
  const successorDigest = `sha256:${pcCbor1Digest({ modules: after, bindings: bindings(orderedAfter) })}`;
  const releases = new Map(
    orderedAfter.map((node) => [node.release.manifest.metadata.id, node.release]),
  );
  // Check every surviving dependent, not just the replacements' own dependencies.
  for (const node of orderedAfter) closure(node.release, releases);
  return {
    before,
    after,
    sourceBindings,
    sourceDigest,
    successorDigest,
    members: preparedMembers.map((member) => ({
      ...member,
      dependencyClosure: closure(member.release, releases),
    })),
  };
}

/** A mutation must compare the exact reviewed descriptor with fresh owner state. */
export function prepareModuleSuccessor(
  source: readonly SuccessorSourceNode[],
  request: ModuleSuccessor,
  successors: ReadonlyMap<string, VerifiedModuleRelease>,
) {
  const descriptor = moduleSuccessorSchema.parse(request);
  const prepared = describeModuleSuccessor(source, descriptor.members, successors);
  if (
    prepared.sourceDigest !== descriptor.sourceDigest ||
    prepared.successorDigest !== descriptor.successorDigest
  )
    throw new ContractError(moduleErrors.staleState);
  return { ...prepared, descriptor };
}

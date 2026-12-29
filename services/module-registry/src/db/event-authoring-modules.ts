import type { PoolClient } from 'pg';
import { eventVisibility } from '../../../../packages/security-kernel/src/event-visibility.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { resolveDependencies, type ExactDependency } from '../domain/dependency-resolver.js';
import type { RetainedModuleReleaseVerifier } from '../domain/module-release.js';
import type { PolicySemanticDocument } from '../domain/policy-semantics.js';
import { lockModuleAdmission } from './module-admission-lock.js';
import { readVerifiedModuleLifecycleSnapshot } from './module-lifecycle-snapshot.js';
import { readModuleListProvenance } from './module-provenance-reads.js';
import { assertPolicyModuleSuccessor } from './policy-module-successor-binding.js';

type Binding = PolicySemanticDocument['moduleBindings'][number];
const tagged = (bytes: Buffer) => `sha256:${bytes.toString('hex')}`;

/** Current verified union of preserved contributions and this event family.
 * The admission fence protects all reads until the immutable policy is committed.
 * Unrelated installed roots never become new policy dependencies. */
export async function readEventAuthoringModules(
  client: PoolClient,
  base: PolicySemanticDocument,
  verify: RetainedModuleReleaseVerifier,
): Promise<readonly Binding[]> {
  await lockModuleAdmission(client, base, true);
  type Node = Awaited<ReturnType<typeof readVerifiedModuleLifecycleSnapshot>>[number];
  const available = new Map<string, Node>();
  const selected = new Map<string, Binding>();
  const edges: ExactDependency[] = [];
  const visit = async (id: string): Promise<void> => {
    if (selected.has(id)) return;
    const matches = await readVerifiedModuleLifecycleSnapshot(
      client,
      base.participantId,
      base.privacyDomainId,
      verify,
      false,
      id,
    );
    const node = matches[0];
    if (
      matches.length !== 1 ||
      !node ||
      node.release.manifest.metadata.id !== id ||
      !node.configuration.active ||
      !node.configuration.activeManifest?.equals(node.release.manifestDigest)
    )
      throw new ContractError(policyErrors.invalidSemantics, 'Required policy module unavailable');
    available.set(id, node);
    const manifest = node.release.manifest;
    selected.set(id, {
      moduleId: id,
      semanticVersion: manifest.metadata.version,
      manifestDigest: tagged(node.release.manifestDigest),
      configurationDigest: tagged(node.configuration.digest),
    });
    for (const dependency of manifest.dependencies) {
      edges.push({
        edgeId: dependency.edgeId,
        consumerModuleId: id,
        providerModuleId: dependency.providerModuleId,
        capabilityId: dependency.capabilityId,
        semanticVersion: dependency.version,
        providerManifestDigest: dependency.manifestDigest,
      });
      await visit(dependency.providerModuleId);
    }
  };
  for (const binding of base.moduleBindings) await visit(binding.moduleId);
  await visit(eventVisibility.moduleId);
  await visit(eventVisibility.rpcModuleId);
  resolveDependencies(
    [...selected.values()].map((binding) => ({
      ...binding,
      capabilities: available
        .get(binding.moduleId)!
        .release.manifest.capabilities.provided.map((capability) => capability.capabilityId),
    })),
    edges,
  );
  const changed = base.moduleBindings.filter((before) => {
    const current = selected.get(before.moduleId)!;
    return (
      current.semanticVersion !== before.semanticVersion ||
      current.manifestDigest !== before.manifestDigest ||
      current.configurationDigest !== before.configurationDigest
    );
  });
  if (changed.length) {
    const nodes = changed.map((binding) => available.get(binding.moduleId)!);
    const proofs = await readModuleListProvenance(
      client,
      base,
      nodes.map((node) => ({ id: node.stored.moduleInstallationId })),
    );
    const history = new Map<string, Awaited<ReturnType<typeof readModuleListProvenance>>[number]>();
    for (const [index, before] of changed.entries()) {
      const current = nodes[index]!;
      const proof = proofs.find((proof) => proof.id === current.stored.moduleInstallationId);
      if (!proof)
        throw new ContractError(policyErrors.invalidSemantics, 'Policy successor evidence missing');
      await assertPolicyModuleSuccessor(client, base, before, current, proof, history);
    }
  }
  return [...selected.values()].sort((a, b) =>
    a.moduleId < b.moduleId ? -1 : a.moduleId > b.moduleId ? 1 : 0,
  );
}

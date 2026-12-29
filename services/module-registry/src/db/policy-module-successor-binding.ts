import { moduleReleaseHistoryLimit } from '../domain/module-release-limits.js';
import type { PoolClient } from 'pg';
import type { AdmissionState } from './module-admission-state.js';
import { readModuleSuccessorHistory } from './module-successor-history.js';
import { decodeCbor } from '../../../../packages/security-kernel/src/canonical-cbor.js';
import { moduleSuccessorOperation } from '../../../../packages/security-kernel/src/module-mutation-operations.js';
import { uuidBytes } from '../../../../packages/security-kernel/src/business-transition/payload.js';
import { ContractError, policyErrors, policyRejectionReasons } from '../domain/errors.js';
import type { PolicySemanticDocument } from '../domain/policy-semantics.js';
import type { readVerifiedModuleLifecycleSnapshot } from './module-lifecycle-snapshot.js';
import type { ModuleListProvenance } from './module-provenance-reads.js';
import { verifyModuleSuccessorMemberReceipt } from './module-successor-state.js';

type Node = Awaited<ReturnType<typeof readVerifiedModuleLifecycleSnapshot>>[number];
type Binding = PolicySemanticDocument['moduleBindings'][number];
const unavailable = (): never => {
  throw new ContractError(
    policyErrors.invalidSemantics,
    'Policy module successor unavailable',
    policyRejectionReasons.moduleLineageUnavailable,
  );
};

/** A changed historical policy binding must be linked by exact committed
 * member transitions to the current admitted cohort. Release trust is separately checked by the caller.
 * No latest-by-name mapping or compatibility assertion supplied by the browser. */
export async function assertPolicyModuleSuccessor(
  client: PoolClient,
  scope: Pick<PolicySemanticDocument, 'participantId' | 'privacyDomainId'>,
  before: Binding,
  current: Node,
  proof: ModuleListProvenance,
  history: Map<string, ModuleListProvenance>,
): Promise<void> {
  if (
    proof.operation !== moduleSuccessorOperation.catalogOperationId ||
    proof.id !== current.stored.moduleInstallationId ||
    proof.operationId !== current.stored.lifecycleOperationId ||
    !proof.membersCbor ||
    !proof.membersDigest ||
    !proof.preservationDigest ||
    !proof.comparisonDigest ||
    !proof.sourceDigest ||
    !proof.successorDigest ||
    !current.stored.admissionDependencyDigest
  )
    return unavailable();
  let snapshot: {
    installationId: string;
    versionId: string;
    configurationId: string;
    state: AdmissionState;
  } = {
    installationId: current.stored.moduleInstallationId,
    versionId: current.stored.moduleVersionId,
    configurationId: current.configuration.configurationId,
    state: {
      moduleId: current.release.manifest.metadata.id,
      semanticVersion: current.release.manifest.metadata.version,
      manifestDigest: current.release.manifestDigest,
      configurationDigest: current.configuration.digest,
      dependencyDigest: current.stored.admissionDependencyDigest,
      state: current.stored.state,
      activeManifestDigest: current.configuration.activeManifest,
      generation: current.configuration.generation,
      active: current.configuration.active,
      revision: current.stored.revision,
      evaluationDigest: current.configuration.evaluationDigest,
    },
  };
  const seen = new Set<string>();
  // Same finite upper bound as the retained release catalogue. Each verified
  // hop also strictly decreases revision/generation; no timestamp guessing.
  for (let depth = 0; depth < moduleReleaseHistoryLimit; depth += 1) {
    if (seen.has(proof.operationId)) return unavailable();
    seen.add(proof.operationId);
    if (
      !proof.membersCbor ||
      !proof.membersDigest ||
      !proof.preservationDigest ||
      !proof.comparisonDigest ||
      !proof.sourceDigest ||
      !proof.successorDigest
    )
      return unavailable();
    verifyModuleSuccessorMemberReceipt({
      ...scope,
      ...snapshot,
      membersCbor: proof.membersCbor,
      metadata: {
        membersDigest: proof.membersDigest,
        preservationDigest: proof.preservationDigest,
        comparisonDigest: proof.comparisonDigest,
        sourceDigest: proof.sourceDigest,
        successorDigest: proof.successorDigest,
      },
      profileDigest: proof.profileDigest,
      anchorId: proof.anchorId,
      anchorRevision: proof.anchorRevision,
      afterPreimage: proof.afterPreimage,
    });
    // The receipt verifier has already checked the canonical bounded cohort and
    // its exact current member/anchor. Compare that member's signed before tuple.
    const members: unknown = decodeCbor(proof.membersCbor);
    if (!Array.isArray(members)) return unavailable();
    const member: unknown = members.find(
      (value: unknown) =>
        value instanceof Map &&
        Buffer.isBuffer(value.get(1)) &&
        value.get(1).equals(uuidBytes(current.stored.moduleInstallationId)),
    );
    if (!(member instanceof Map)) return unavailable();
    const prior: unknown = member.get(10);
    if (!(prior instanceof Map)) return unavailable();
    const manifest: unknown = prior.get(2);
    const configuration: unknown = prior.get(4);
    if (
      prior.get(0) === before.moduleId &&
      prior.get(1) === before.semanticVersion &&
      Buffer.isBuffer(manifest) &&
      manifest.equals(Buffer.from(before.manifestDigest.slice(7), 'hex')) &&
      Buffer.isBuffer(configuration) &&
      configuration.equals(Buffer.from(before.configurationDigest.slice(7), 'hex'))
    )
      return;
    const previousOperation = member.get(12);
    const previousRevision = member.get(4),
      previousGeneration = member.get(8);
    if (
      !Buffer.isBuffer(previousOperation) ||
      previousOperation.length !== 16 ||
      typeof previousRevision !== 'bigint' ||
      previousRevision < 1n ||
      previousRevision + 1n !== BigInt(snapshot.state.revision) ||
      typeof previousGeneration !== 'bigint' ||
      previousGeneration < 1n ||
      previousGeneration + 1n !== BigInt(snapshot.state.generation)
    )
      return unavailable();
    const hex = previousOperation.toString('hex');
    const operationId = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    const bytes = (key: number): Buffer => {
      const value: unknown = prior.get(key);
      if (!Buffer.isBuffer(value) || value.length !== 32) return unavailable();
      return value;
    };
    const uuid = (key: number): string => {
      const value: unknown = member.get(key);
      if (!Buffer.isBuffer(value) || value.length !== 16) return unavailable();
      const h = value.toString('hex');
      return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    };
    if (
      prior.size !== 11 ||
      prior.get(0) !== before.moduleId ||
      typeof prior.get(1) !== 'string' ||
      prior.get(5) !== 'ENABLED' ||
      prior.get(6) !== 1n ||
      prior.get(7) !== previousGeneration ||
      prior.get(8) !== 1n
    )
      return unavailable();
    snapshot = {
      installationId: snapshot.installationId,
      versionId: uuid(2),
      configurationId: uuid(6),
      state: {
        moduleId: before.moduleId,
        semanticVersion: prior.get(1),
        manifestDigest: bytes(2),
        dependencyDigest: bytes(3),
        configurationDigest: bytes(4),
        state: 'ENABLED',
        activeManifestDigest: bytes(10),
        generation: String(previousGeneration),
        active: true,
        revision: String(previousRevision),
        evaluationDigest: bytes(9),
      },
    };
    let historical = history.get(operationId);
    if (!historical) {
      historical = await readModuleSuccessorHistory(
        client,
        scope,
        operationId,
        snapshot.installationId,
      );
      history.set(operationId, historical);
    }
    proof = historical;
  }
  return unavailable();
}

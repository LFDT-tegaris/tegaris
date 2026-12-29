import { createHash } from 'node:crypto';
import { canonicalJson } from '../../../control-api/src/configuration/digest.js';
import type { Pool } from 'pg';
import { AtomicConfigurationMutation } from '../../../control-api/src/configuration/persistence/atomic-mutation.js';
import { lockEvidenceLifecycle } from '../../../control-api/src/evidence/lifecycle-fence.js';
import type { ConfigurationBusinessEvidence } from '../../../control-api/src/configuration/persistence/business-receipt-writer.js';
import type { MutationContext } from '../../../control-api/src/configuration/persistence/types.js';
import {
  revalidateBoundAuthorities,
  type AuthorityFence,
  type BoundAuthority,
} from '../../../identity-service/src/db/authority-fence.js';
import type { IdentityRuntimeVerifier } from '../../../identity-service/src/domain/identity-runtime-crypto.js';
import { ContractError, moduleErrors } from '../domain/errors.js';
import { evaluateModuleSuccessor } from '../domain/module-successor-evaluation.js';
import { admitLocalSuccessorEvidence } from '../domain/module-successor-evidence.js';
import { prepareModuleSuccessor } from '../domain/module-successor-preparation.js';
import type { RetainedModuleRelease, VerifiedModuleRelease } from '../domain/module-release.js';
import {
  moduleSuccessorOperation,
  moduleSuccessorSchema,
  type ModuleSuccessor,
} from '../module-successor-contract.js';
import type { ModuleReleaseCatalog } from '../public-module-http.js';
import { lockModuleReleaseAdmission } from './module-admission-lock.js';
import { readModuleAdmissionState, type AdmissionState } from './module-admission-state.js';
import { readVerifiedModuleLifecycleSnapshot } from './module-lifecycle-snapshot.js';
import { insertModuleLifecycleEvaluation } from './module-lifecycle-writes.js';
import { readModuleSuccessorMetadata } from './module-successor-reads.js';
import {
  bindModuleSuccessorTransition,
  encodeModuleSuccessorMembers,
  type ModuleSuccessorMemberState,
} from './module-successor-state.js';
import {
  deactivatePredecessorConfiguration,
  insertModuleSuccessorTransition,
  insertSuccessorConfiguration,
  replaceModuleInstallation,
} from './module-successor-writes.js';
import { retainModuleReleaseVersion } from './module-version-store.js';

const digestBytes = (value: string) => Buffer.from(value.slice(7), 'hex');

/** One exact cohort, candidate, independent approval and transaction. This owner
 * prepares no second active graph and does not issue runtime authority. */
export async function mutateModuleSuccessor(
  pool: Pool,
  context: MutationContext,
  request: ModuleSuccessor,
  catalog: ModuleReleaseCatalog,
  identity: IdentityRuntimeVerifier | undefined,
  evidence: ConfigurationBusinessEvidence | undefined,
) {
  const parsed = moduleSuccessorSchema.safeParse(request);
  if (
    !parsed.success ||
    !identity ||
    !evidence ||
    context.catalogOperationId !== moduleSuccessorOperation.catalogOperationId ||
    context.actionIntentId !== moduleSuccessorOperation.actionIntentId ||
    context.resourceType !== moduleSuccessorOperation.resourceType ||
    context.operationClass !== moduleSuccessorOperation.operationClass ||
    context.aggregateType !== moduleSuccessorOperation.aggregateType ||
    request.targetRef !== `urn:openpc:resource:${context.resourceId}` ||
    request.expectedRevision !== context.expectedRevision ||
    request.actionIntentDigest !== context.actionIntentDigest ||
    canonicalJson(context.candidate) !== canonicalJson(request) ||
    !catalog.lookupSuccessorComparison
  )
    throw new ContractError(moduleErrors.untrustedEvidence);
  // No deployment-file I/O while holding database locks. A preparation error
  // rejects a new write, but cannot mask an authorized committed replay.
  let releases: ReadonlyMap<string, RetainedModuleRelease> | undefined;
  let comparison: Buffer | undefined;
  let preparationError: unknown;
  try {
    releases = await catalog.prepare(request.members.map((m) => m.successorManifestDigest));
    comparison = await catalog.lookupSuccessorComparison(request.evidence.comparisonDigest);
    if (!comparison) throw new ContractError(moduleErrors.untrustedEvidence);
  } catch (error) {
    preparationError = error;
    releases = undefined;
  }
  const scope = context.authorization;
  // Reset on each serialization attempt. The ordinary mutation owner has
  // already locked these exact paths; child checks must discover no new path.
  let memberAuthorities: readonly BoundAuthority[] = [];
  let held: AuthorityFence = {};
  return new AtomicConfigurationMutation(pool, identity, evidence, async (client) => {
    await lockEvidenceLifecycle(client, scope.participantId, scope.privacyDomainId);
  }).execute(
    context,
    async (client, anchorId, operationId, authority) => {
      const businessAuthorities = authority.authorities.filter(
        (bound) =>
          bound.actionIntentId === context.actionIntentId &&
          bound.catalogOperationId === context.catalogOperationId,
      );
      if (
        !businessAuthorities.some((bound) => bound.principalId === scope.principalId) ||
        !businessAuthorities.some(
          (bound) =>
            bound.principalId === scope.checkerPrincipalId &&
            bound.principalId !== scope.principalId,
        )
      )
        throw new ContractError(moduleErrors.untrustedEvidence);
      memberAuthorities = request.members.flatMap((member) =>
        businessAuthorities.map((bound) => ({
          ...bound,
          resourceId: member.targetRef.slice('urn:openpc:resource:'.length),
        })),
      );
      held = authority.fence;
      // A permission on the anchor alone cannot authorize changing its peers.
      await revalidateBoundAuthorities(client, scope.participantId, memberAuthorities, held);
      if (!releases) throw preparationError;
      if (!comparison) throw new ContractError(moduleErrors.untrustedEvidence);
      await lockModuleReleaseAdmission(client, scope);
      const source = (
        await readVerifiedModuleLifecycleSnapshot(
          client,
          scope.participantId,
          scope.privacyDomainId,
          catalog.verifyRetained,
          true,
        )
      ).filter((node) => node.stored.state === 'ENABLED');
      const successors = new Map<string, VerifiedModuleRelease>();
      const versionIds = new Map<string, string>();
      // The contract orders members by module ID, matching global version locks.
      // Revalidate every module at the current transaction time; only artifact
      // bytes were prepared earlier. Rejection rolls back inactive versions.
      for (const member of request.members) {
        const bundle = releases.get(member.successorManifestDigest);
        if (!bundle) throw new ContractError(moduleErrors.untrustedEvidence);
        const release = catalog.verifyRetained(bundle, Date.now());
        if (
          release.manifest.metadata.id !== member.moduleId ||
          release.manifest.metadata.version !== member.successorVersion ||
          !release.manifestDigest.equals(digestBytes(member.successorManifestDigest))
        )
          throw new ContractError(moduleErrors.incompatibleRelease);
        successors.set(member.successorManifestDigest, release);
        versionIds.set(member.moduleId, await retainModuleReleaseVersion(client, release, bundle));
      }
      const prepared = prepareModuleSuccessor(source, request, successors);
      const admitted = admitLocalSuccessorEvidence(prepared, scope, comparison);
      const evaluated = evaluateModuleSuccessor(prepared, {
        ...scope,
        authorityDigest: scope.evidenceDigest,
      });
      const beforeStates = new Map<string, AdmissionState>();
      for (const member of prepared.members) {
        const id = member.previous.stored.moduleInstallationId;
        const before = await readModuleAdmissionState(client, { ...context, resourceId: id });
        if (!before || !member.previous.stored.lifecycleOperationId)
          throw new ContractError(moduleErrors.incompatibleRelease);
        beforeStates.set(id, before);
      }
      const anchor = prepared.members.find(
        (member) => member.previous.stored.moduleInstallationId === anchorId,
      )!;
      const previousMetadata = await readModuleSuccessorMetadata(
        client,
        scope,
        anchor.previous.stored.lifecycleOperationId!,
      );
      const revision = (BigInt(context.expectedRevision) + 1n).toString();
      await insertModuleLifecycleEvaluation(client, {
        ...scope,
        operationId,
        moduleInstallationId: anchorId,
        revision,
        ...evaluated,
      });
      const changed: ModuleSuccessorMemberState[] = [];
      for (const member of prepared.members) {
        const prior = member.previous;
        const id = prior.stored.moduleInstallationId;
        const versionId = versionIds.get(member.descriptor.moduleId)!;
        await deactivatePredecessorConfiguration(client, scope, {
          moduleInstallationId: id,
          configurationId: prior.configuration.configurationId,
          generation: prior.configuration.generation,
        });
        const configurationId = await insertSuccessorConfiguration(client, scope, {
          moduleInstallationId: id,
          generation: member.generation,
          configurationCbor: member.release.configurationCbor,
          configurationDigest: member.release.configurationDigest,
        });
        await replaceModuleInstallation(client, scope, {
          moduleInstallationId: id,
          oldVersionId: prior.stored.moduleVersionId,
          newVersionId: versionId,
          expectedRevision: prior.stored.revision,
          oldManifestDigest: prior.release.manifestDigest,
          newManifestDigest: member.release.manifestDigest,
          dependencyDigest: Buffer.from(member.dependencyClosure.closureDigest, 'hex'),
          evaluationDigest: evaluated.resultDigest,
          operationId,
          authorityEpoch: scope.authorityEpoch,
          delegationEpoch: scope.delegationEpoch,
        });
        const after = await readModuleAdmissionState(client, { ...context, resourceId: id });
        if (!after) throw new ContractError(moduleErrors.incompatibleRelease);
        changed.push({
          installationId: id,
          beforeVersionId: prior.stored.moduleVersionId,
          afterVersionId: versionId,
          beforeConfigurationId: prior.configuration.configurationId,
          afterConfigurationId: configurationId,
          beforeOperationId: prior.stored.lifecycleOperationId!,
          before: beforeStates.get(id)!,
          after,
        });
      }
      const membersCbor = encodeModuleSuccessorMembers(changed);
      const metadata = {
        sourceDigest: digestBytes(prepared.sourceDigest),
        successorDigest: digestBytes(prepared.successorDigest),
        membersDigest: createHash('sha256').update(membersCbor).digest(),
        preservationDigest: digestBytes(request.evidence.preservationDigest),
        comparisonDigest: digestBytes(request.evidence.comparisonDigest),
      };
      await insertModuleSuccessorTransition(client, scope, {
        operationId,
        ...metadata,
        membersCbor,
        preservationEvidence: admitted.preservationBytes,
        comparisonEvidence: admitted.comparisonBytes,
      });
      const anchorChange = changed.find((member) => member.installationId === anchorId)!;
      return {
        result: undefined,
        revision,
        outboxEventType: 'io.openpc.control.command.committed.v1',
        businessState: bindModuleSuccessorTransition(
          context,
          anchorChange.before,
          anchorChange.after,
          previousMetadata,
          metadata,
        ),
      };
    },
    undefined,
    async (client) => {
      memberAuthorities = [];
      held = {};
      return {
        revalidate: () =>
          revalidateBoundAuthorities(client, scope.participantId, memberAuthorities, held),
        release: async () => {},
      };
    },
  );
}

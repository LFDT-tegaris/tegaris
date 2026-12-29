import type { Pool } from 'pg';
import { ContractError, moduleErrors } from '../domain/errors.js';
import { sha256 } from '../domain/digest.js';
import { evaluateModuleSuccessor } from '../domain/module-successor-evaluation.js';
import {
  admitLocalSuccessorEvidence,
  moduleSuccessorComparisonSchema,
  successorPreservationEvidence,
} from '../domain/module-successor-evidence.js';
import {
  describeModuleSuccessor,
  prepareModuleSuccessor,
} from '../domain/module-successor-preparation.js';
import type { VerifiedModuleRelease } from '../domain/module-release.js';
import {
  moduleSuccessorOperation,
  moduleSuccessorPreparationSchema,
  moduleSuccessorSelectionSchema,
} from '../module-successor-contract.js';
import type { ModuleReleaseCatalog } from '../public-module-http.js';
import { lockModuleAdmission } from './module-admission-lock.js';
import { readVerifiedModuleLifecycleSnapshot } from './module-lifecycle-snapshot.js';
import { assertActionIntent, inScope, type PublicApprovalScope } from './public-approval-store.js';

/** An authorized read of protected deployment observations and current owner
 * state. Preparation does not stage a candidate, write a version, or sign. */
export async function previewModuleSuccessor(
  pool: Pool,
  scope: PublicApprovalScope,
  input: unknown,
  catalog: ModuleReleaseCatalog,
) {
  const selection = moduleSuccessorSelectionSchema.parse(input);
  const comparisonBytes = await catalog.lookupSuccessorComparison?.(selection.comparisonDigest);
  if (!comparisonBytes) throw new ContractError(moduleErrors.untrustedEvidence);
  let comparison: ReturnType<typeof moduleSuccessorComparisonSchema.parse>;
  try {
    comparison = moduleSuccessorComparisonSchema.parse(
      JSON.parse(comparisonBytes.toString('utf8')),
    );
  } catch {
    throw new ContractError(moduleErrors.untrustedEvidence);
  }
  if (
    comparison.participantId !== scope.participantId ||
    comparison.privacyDomainId !== scope.privacyDomainId ||
    selection.targetRef !== `urn:openpc:resource:${scope.authority.resourceId}`
  )
    throw new ContractError(moduleErrors.untrustedEvidence);
  const anchor = comparison.members.find((member) => member.targetRef === selection.targetRef);
  if (!anchor || anchor.expectedRevision !== selection.expectedRevision)
    throw new ContractError(moduleErrors.staleState);
  const authorities = comparison.members.map((member) => ({
    ...scope.authority,
    resourceId: member.targetRef.slice('urn:openpc:resource:'.length),
  }));
  const releases = await catalog.prepare(comparison.members.map((m) => m.successorManifestDigest));
  return inScope(
    pool,
    scope,
    async (client) => {
      await assertActionIntent(client, scope, 'READ', ['modules']);
      await lockModuleAdmission(client, scope, true);
      const source = (
        await readVerifiedModuleLifecycleSnapshot(
          client,
          scope.participantId,
          scope.privacyDomainId,
          catalog.verifyRetained,
        )
      ).filter((node) => node.stored.state === 'ENABLED');
      const successors = new Map<string, VerifiedModuleRelease>();
      for (const member of comparison.members) {
        const bundle = releases.get(member.successorManifestDigest);
        if (!bundle) throw new ContractError(moduleErrors.untrustedEvidence);
        successors.set(member.successorManifestDigest, catalog.verifyRetained(bundle, Date.now()));
      }
      const described = describeModuleSuccessor(source, comparison.members, successors);
      const preservation = successorPreservationEvidence(described, scope);
      const preparation = moduleSuccessorPreparationSchema.parse({
        targetRef: selection.targetRef,
        expectedRevision: selection.expectedRevision,
        sourceDigest: described.sourceDigest,
        successorDigest: described.successorDigest,
        members: comparison.members,
        evidence: {
          migrationStrategy: 'EXPAND_MIGRATE_CONTRACT',
          preservationDigest: preservation.digest,
          comparisonDigest: selection.comparisonDigest,
        },
      });
      const actionDigest = await assertActionIntent(
        client,
        {
          ...scope,
          actionIntentId: moduleSuccessorOperation.actionIntentId,
        },
        'UPDATE',
        ['modules'],
      );
      const prepared = prepareModuleSuccessor(
        source,
        {
          ...preparation,
          actionIntentId: moduleSuccessorOperation.actionIntentId,
          actionIntentDigest: `sha256:${actionDigest.toString('hex')}`,
          reason: 'Read-only preparation of the exact proposed successor cohort.',
        },
        successors,
      );
      admitLocalSuccessorEvidence(prepared, scope, comparisonBytes);
      evaluateModuleSuccessor(prepared, {
        ...scope,
        authorityDigest: Buffer.from(sha256(scope.authority), 'hex'),
      });
      return preparation;
    },
    async () => ({ authorities }),
  );
}

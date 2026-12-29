import { moduleInventoryLimit } from './module-release-limits.js';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../../../control-api/src/configuration/digest.js';
import { moduleCommandDigestSchema as digest } from '../module-command-contract.js';
import { ContractError, moduleErrors } from './errors.js';
import { moduleSuccessorMembersSchema } from '../module-successor-contract.js';
import type {
  describeModuleSuccessor,
  prepareModuleSuccessor,
} from './module-successor-preparation.js';

const checks = [
  'ADMINISTRATION_READBACK',
  'NATIVE_CORE_COMPARISON',
  'ADDITIVE_SCHEMA_PRESERVATION',
] as const;
export const moduleSuccessorComparisonSchema = z.strictObject({
  schemaVersion: z.literal('1.0.0'),
  kind: z.literal('LOCAL_MODULE_SUCCESSOR_COMPARISON'),
  participantId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  sourceDigest: digest,
  successorDigest: digest,
  members: moduleSuccessorMembersSchema,
  observedAt: z.iso.datetime(),
  sourceImageCorrespondence: z.enum(['MATCH', 'HISTORICAL_MISMATCH_RECORDED']),
  artifacts: z
    .array(z.strictObject({ moduleId: z.string(), beforeDigest: digest, afterDigest: digest }))
    .min(1)
    .max(moduleInventoryLimit),
  checks: z
    .array(
      z.strictObject({
        checkId: z.enum(checks),
        inputDigest: digest,
        beforeDigest: digest,
        afterDigest: digest,
      }),
    )
    .length(checks.length),
});

export function successorPreservationEvidence(
  prepared: Pick<
    ReturnType<typeof describeModuleSuccessor>,
    'members' | 'sourceDigest' | 'successorDigest'
  >,
  scope: { readonly participantId: string; readonly privacyDomainId: string },
) {
  // These are actual retained row identities. Old versions/configurations stay
  // addressable; the transition changes current pointers, not their signed bytes.
  const projection = {
    schemaVersion: '1.0.0',
    kind: 'MODULE_SUCCESSOR_RETAINED_HISTORY',
    participantId: scope.participantId,
    privacyDomainId: scope.privacyDomainId,
    sourceDigest: prepared.sourceDigest,
    successorDigest: prepared.successorDigest,
    members: prepared.members.map(({ descriptor, previous }) => ({
      installationId: previous.stored.moduleInstallationId,
      moduleVersionId: previous.stored.moduleVersionId,
      configurationId: previous.configuration.configurationId,
      revision: descriptor.expectedRevision,
      generation: descriptor.currentGeneration,
      manifestDigest: descriptor.currentManifestDigest,
      configurationDigest: `sha256:${previous.release.configurationDigest.toString('hex')}`,
    })),
  };
  const bytes = Buffer.from(canonicalJson(projection));
  return { bytes, digest: `sha256:${createHash('sha256').update(bytes).digest('hex')}` };
}

/** A protected deployment-owner observation, never a browser-supplied PASS flag.
 * Local comparison is not certification of a production migration programme. */
export function admitLocalSuccessorEvidence(
  prepared: ReturnType<typeof prepareModuleSuccessor>,
  scope: { readonly participantId: string; readonly privacyDomainId: string },
  comparisonBytes: Buffer,
  now = Date.now(),
) {
  if (comparisonBytes.length === 0 || comparisonBytes.length > 65536)
    throw new ContractError(moduleErrors.untrustedEvidence);
  let comparison: z.infer<typeof moduleSuccessorComparisonSchema>;
  try {
    comparison = moduleSuccessorComparisonSchema.parse(
      JSON.parse(comparisonBytes.toString('utf8')),
    );
  } catch {
    throw new ContractError(moduleErrors.untrustedEvidence);
  }
  const preservation = successorPreservationEvidence(prepared, scope);
  const comparisonDigest = `sha256:${createHash('sha256').update(comparisonBytes).digest('hex')}`;
  const artifacts = prepared.members.map(({ descriptor, previous, release }) => ({
    moduleId: descriptor.moduleId,
    beforeDigest: `sha256:${previous.release.artifactDigest.toString('hex')}`,
    afterDigest: `sha256:${release.artifactDigest.toString('hex')}`,
  }));
  if (
    !comparisonBytes.equals(Buffer.from(canonicalJson(comparison))) ||
    comparison.participantId !== scope.participantId ||
    comparison.privacyDomainId !== scope.privacyDomainId ||
    comparison.sourceDigest !== prepared.sourceDigest ||
    comparison.successorDigest !== prepared.successorDigest ||
    canonicalJson(comparison.members) !== canonicalJson(prepared.descriptor.members) ||
    Date.parse(comparison.observedAt) > now ||
    new Set(comparison.checks.map((check) => check.checkId)).size !== checks.length ||
    comparison.checks.some((check) => check.beforeDigest !== check.afterDigest) ||
    canonicalJson(comparison.artifacts) !== canonicalJson(artifacts) ||
    preservation.digest !== prepared.descriptor.evidence.preservationDigest ||
    comparisonDigest !== prepared.descriptor.evidence.comparisonDigest
  )
    throw new ContractError(moduleErrors.untrustedEvidence);
  return { preservationBytes: preservation.bytes, comparisonBytes, comparison };
}

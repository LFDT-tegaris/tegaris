import type { PoolClient } from 'pg';
import type { EnvelopeProposal } from '@openpc/security-kernel';
import {
  readRuntimeCeilingAdmission,
  selectRuntimeCeilingBound,
} from '../../../../packages/security-kernel/src/runtime-ceiling.js';
import {
  assertFactProducerCeilingFacet,
  hasRuntimeScope,
  runtimeCeilingPrivacyIds,
  usesRuntimeCeiling,
} from '../../../../packages/security-kernel/src/identity-envelope/scope-facets.js';
import { AuthorityFenceError, type BoundAuthority } from './authority-fence.js';
import { participantSuperAdminFenceEligible } from './participant-super-admin-fence.js';
import { fenceEnvelopePlatformContext } from './platform-context.js';
import { selectCurrentRuntimeCeiling } from './runtime-ceiling-reads.js';

type LocalScope = { participantId: string; privacyDomainId: string };
type Permission = Pick<EnvelopeProposal, 'participantId' | 'usable' | 'grantable'>;
type Limit = {
  platformContextId: string;
  platformAuthorityEpoch: string;
  platformAuthorityDigest: string;
};

/** The business owner supplies this exact operation; no client profile or role
 * name can choose the issuer's authority. Approval evidence is fenced separately. */
export function participantEnvelopeBusinessActor(
  actor: BoundAuthority,
  operation: 'ID-OP-ENVELOPE-CREATE' | 'ID-OP-ENVELOPE-ACTIVATE',
): BoundAuthority {
  const action =
    operation === 'ID-OP-ENVELOPE-CREATE'
      ? 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1'
      : 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1';
  if (
    actor.actionIntentId !== action ||
    (actor.catalogOperationId !== undefined && actor.catalogOperationId !== operation)
  )
    throw new AuthorityFenceError();
  return { ...actor, catalogOperationId: operation };
}

export async function assertParticipantEnvelopeAdministrator(
  client: PoolClient,
  scope: LocalScope,
  actor: BoundAuthority,
) {
  if (
    actor.privacyDomainId !== scope.privacyDomainId ||
    !(await participantSuperAdminFenceEligible(client, scope.participantId, actor))
  )
    throw new AuthorityFenceError();
}

/** Current independent terminal bound. The existing target-scoped row policy
 * and receipt/root validator require no Platform user session or workspace read. */
export async function assertParticipantEnvelopeLimit(
  client: PoolClient,
  scope: LocalScope,
  actor: Pick<BoundAuthority, 'authorityEnvelopeId'>,
  permission: Permission,
  expected?: Limit,
): Promise<Limit> {
  const privacy = runtimeCeilingPrivacyIds(permission);
  if (
    permission.participantId !== scope.participantId ||
    privacy.length !== 1 ||
    privacy[0] !== scope.privacyDomainId
  )
    throw new AuthorityFenceError();
  const runtime = hasRuntimeScope(permission.usable);
  for (const value of [permission.usable, permission.grantable]) {
    if (
      !usesRuntimeCeiling(value) ||
      hasRuntimeScope(value) !== runtime ||
      Object.values(runtime ? value.administration : value.runtime).some(
        (values) => values.length !== 0,
      )
    )
      throw new AuthorityFenceError();
    assertFactProducerCeilingFacet(value, scope.participantId, scope.privacyDomainId);
  }
  const platform = await fenceEnvelopePlatformContext(
    client,
    scope.participantId,
    actor.authorityEnvelopeId,
  );
  if (!platform) throw new AuthorityFenceError();
  const ceiling = await selectCurrentRuntimeCeiling(client, {
    platformContextId: platform.platformContextId,
    platformEpoch: platform.platformAuthorityEpoch,
    targetParticipantId: scope.participantId,
    targetPrivacyDomainId: scope.privacyDomainId,
  });
  if (!ceiling) throw new AuthorityFenceError();
  try {
    const admission = readRuntimeCeilingAdmission(ceiling);
    assertFactProducerCeilingFacet(admission.scope, scope.participantId, scope.privacyDomainId);
    selectRuntimeCeilingBound(admission, permission);
  } catch {
    throw new AuthorityFenceError();
  }
  const result = {
    ...platform,
    platformAuthorityDigest: `sha256:${ceiling.admissionDigest.toString('hex')}`,
  };
  if (
    expected &&
    (result.platformContextId !== expected.platformContextId ||
      result.platformAuthorityEpoch !== expected.platformAuthorityEpoch ||
      result.platformAuthorityDigest !== expected.platformAuthorityDigest)
  )
    throw new AuthorityFenceError();
  return result;
}

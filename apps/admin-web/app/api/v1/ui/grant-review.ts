import { z } from 'zod';
import { reviewIsCurrent, reviewLifetimeFields } from './review-lifetime';
import {
  grantKinds,
  grantRevision as revision,
  grantRecord,
  grantPermission,
} from '../../../../lib/workbench-shared/components/grant-workflow-contract';
import {
  uuidSchema,
  digestSchema,
  principalCreateAction,
  participantAction,
} from './local-governance-api';
import {
  sealBffPayload,
  openBffPayload,
  type LocalConfig,
  type IdentitySession,
} from './local-runtime';
const reason = z.string().trim().min(10).max(1024);
export const reviewSchema = z
  .object({
    version: z.literal(1),
    issuedAt: z.number().int().nonnegative(),
    ...reviewLifetimeFields,
    sessionId: uuidSchema,
    principalId: uuidSchema,
    contextEpoch: revision,
    kind: grantKinds,
    mutation: z.enum(['CREATE', 'REVOKE', 'NARROW_SCOPE']),
    previousScopeDigest: digestSchema.optional(),
    expectedRevision: revision,
    reason,
    proposedGrant: grantRecord,
    candidateDigest: digestSchema,
    resourceReservationId: z.uuidv7().optional(),
    platformScopeReplacementId: uuidSchema.optional(),
    checkerPrincipalId: uuidSchema.optional(),
    idempotencyKey: z.string().min(16).max(128),
  })
  .strict()
  .refine((value) => (value.kind === 'assignment') === 'principalId' in value.proposedGrant);
export type Review = z.infer<typeof reviewSchema>;
export function responseReview(value: Review, runtime: LocalConfig) {
  return {
    reviewToken: sealBffPayload(value, runtime.cookieKey, 'grant-review'),
    review: {
      reviewExpiresAt: value.expiresAt ?? value.issuedAt + 1_800_000,
      mutation: value.mutation,
      ...(value.previousScopeDigest && { previousScopeDigest: value.previousScopeDigest }),
      kind: value.kind,
      resourceId: value.proposedGrant.id,
      proposedGrant: value.proposedGrant,
      reason: value.reason,
      expectedRevision: value.expectedRevision,
      candidateDigest: value.candidateDigest,
      stepUp: {
        actionIntentId: grantAction(value).id,
        actionIntentDigest: grantAction(value).digest,
        resourceId: value.proposedGrant.id,
        resourceDigest: value.candidateDigest,
      },
    },
  };
}
export function openReview(token: string, runtime: LocalConfig, session: IdentitySession) {
  const value = reviewSchema.safeParse(openBffPayload(token, runtime.cookieKey, 'grant-review'));
  if (
    !value.success ||
    !reviewIsCurrent(value.data) ||
    value.data.sessionId !== session.sessionId ||
    value.data.principalId !== session.principalId ||
    value.data.contextEpoch !== session.contextEpoch ||
    value.data.proposedGrant.participantId !== session.participantId ||
    value.data.proposedGrant.privacyDomainIds.length !== 1 ||
    value.data.proposedGrant.privacyDomainIds[0] !== session.privacyDomainId
  )
    return undefined;
  return value.data;
}
export function grantAction(value: { mutation: string }) {
  return value.mutation === 'CREATE' ? principalCreateAction : participantAction;
}
export function grantBody(
  value: Pick<Review, 'kind' | 'mutation' | 'proposedGrant'> &
    Partial<Pick<Review, 'expectedRevision' | 'previousScopeDigest'>>,
) {
  if (value.mutation === 'REVOKE') return {};
  if (value.mutation === 'NARROW_SCOPE')
    return {
      assignmentId: value.proposedGrant.id,
      expectedRevision: value.expectedRevision,
      previousScopeDigest: value.previousScopeDigest,
      resourceIds: value.proposedGrant.resourceIds,
    };
  const grant = value.proposedGrant;
  const permission = grantPermission.strip().parse(grant);
  return 'principalId' in grant
    ? {
        ...permission,
        assignmentId: grant.id,
        principalId: grant.principalId,
        authorityEnvelopeId: grant.authorityEnvelopeId,
        scopeDigest: grant.scopeDigest,
        ...(grant.roleId ? { roleId: grant.roleId } : {}),
        ...(grant.groupId ? { groupId: grant.groupId } : {}),
      }
    : {
        ...permission,
        delegationId: grant.id,
        parentId: grant.parentId,
        granteeId: grant.granteeId,
        scopeDigest: grant.scopeDigest,
      };
}
export function candidate(
  value: Pick<Review, 'kind' | 'mutation' | 'proposedGrant'> &
    Partial<Pick<Review, 'expectedRevision' | 'previousScopeDigest'>>,
) {
  if (value.mutation === 'NARROW_SCOPE') return grantBody(value);
  if (value.mutation === 'REVOKE') return { kind: value.kind, targetId: value.proposedGrant.id };
  return {
    id: value.proposedGrant.id,
    participantId: value.proposedGrant.participantId,
    state: 'ACTIVE',
    delegationEpoch: '0',
    ...('grantorId' in value.proposedGrant ? { grantorId: value.proposedGrant.grantorId } : {}),
    ...grantBody(value),
  };
}

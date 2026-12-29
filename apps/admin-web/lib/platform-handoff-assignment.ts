import { z } from 'zod';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { onboardingActions } from '../../../packages/security-kernel/src/onboarding-identifiers';
import { actorSchema, scopeBody } from './platform-scope-handoff-review';
import {
  grantPermission,
  assignmentGrant,
} from './workbench-shared/components/grant-workflow-contract';
import type { SimulationActor } from './event-simulation';

const hash = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const handoffPreparation = z.object({
  actor: actorSchema,
  approval: z.object({
    approvalRequestId: z.string(),
    actionIntentId: z.string(),
    candidateDigest: hash,
    makerSubjectRef: z.string(),
    checkerSubjectRef: z.string().nullable(),
  }),
  candidate: z.object({ candidateDigest: hash, state: z.string() }),
  body: scopeBody,
});
export async function handoffHash(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((value) => value.toString(16).padStart(2, '0'))
    .join('')}`;
}
export async function declaredAssignment(
  preparation: z.infer<typeof handoffPreparation>,
  actor: SimulationActor,
  preparationId: string,
  principalId: string,
) {
  if (
    preparation.actor.sessionId !== actor.sessionId ||
    preparation.actor.principalId !== actor.principalId ||
    preparation.actor.participantId !== actor.participantId ||
    preparation.actor.privacyDomainId !== actor.privacyDomainId ||
    preparation.actor.contextEpoch !== actor.contextEpoch ||
    preparation.body.schema !== 'pc.identity.platform-scope-replacement' ||
    preparation.approval.approvalRequestId !== `urn:openpc:resource:${preparationId}` ||
    preparation.approval.actionIntentId !== onboardingActions.updateParticipant ||
    preparation.candidate.state !== 'CONSUMED' ||
    !preparation.approval.checkerSubjectRef ||
    preparation.approval.checkerSubjectRef === preparation.approval.makerSubjectRef ||
    preparation.approval.candidateDigest !== preparation.candidate.candidateDigest ||
    preparation.candidate.candidateDigest !== (await handoffHash(preparation.body))
  )
    throw Error('Preparation changed');
  const admin = preparation.body.administrators.find((item) => item.principalId === principalId);
  if (
    !admin ||
    admin.usable.administration.participantIds.length !== 1 ||
    admin.usable.administration.participantIds[0] !== actor.participantId ||
    admin.usable.administration.privacyDomainIds.length !== 1 ||
    admin.usable.administration.privacyDomainIds[0] !== actor.privacyDomainId ||
    BigInt(admin.usable.validFromNs) % 1000000n !== 0n ||
    BigInt(admin.usable.validUntilNs) % 1000000n !== 0n
  )
    throw Error('Administrator scope changed');
  const permission = grantPermission.parse({
    privacyDomainIds: admin.usable.administration.privacyDomainIds,
    actionIntentIds: [...admin.usable.administration.actionIntentIds].sort(),
    capabilityIds: [],
    resourceIds: [...admin.usable.administration.resourceIds].sort(),
    riskClasses: [...admin.usable.administration.riskClasses].sort(),
    validFrom: new Date(Number(BigInt(admin.usable.validFromNs) / 1000000n)).toISOString(),
    validUntil: new Date(Number(BigInt(admin.usable.validUntilNs) / 1000000n)).toISOString(),
    makerCheckerRequired: true,
    stepUpRequired: true,
    onwardDelegationDepth: 0,
  });
  if (!permission.validUntil || Date.parse(permission.validUntil) <= Date.now())
    throw Error('Administrator validity expired');
  return { admin, permission, checker: preparation.approval.checkerSubjectRef };
}
export async function validateDeclaredGrant(
  value: unknown,
  actor: SimulationActor,
  declaration: Awaited<ReturnType<typeof declaredAssignment>>,
) {
  const grant = assignmentGrant.parse(value),
    { admin, permission } = declaration;
  const scopeDigest = await handoffHash({ participantId: actor.participantId, ...permission });
  if (
    grant.id !== admin.assignmentId ||
    grant.participantId !== actor.participantId ||
    grant.principalId !== admin.principalId ||
    grant.authorityEnvelopeId !== admin.envelopeId ||
    grant.roleId !== `urn:openpc:role:${admin.roleId}` ||
    grant.groupId !== undefined ||
    grant.state !== 'ACTIVE' ||
    grant.delegationEpoch !== '0' ||
    grant.scopeDigest !== scopeDigest ||
    canonicalJson(grantPermission.strip().parse(grant)) !== canonicalJson(permission)
  )
    throw Error('Assignment differs from declared scope');
  const candidate = {
    id: grant.id,
    participantId: grant.participantId,
    state: 'ACTIVE',
    delegationEpoch: '0',
    ...permission,
    assignmentId: grant.id,
    principalId: grant.principalId,
    authorityEnvelopeId: grant.authorityEnvelopeId,
    scopeDigest,
    roleId: grant.roleId,
  };
  return { grant, candidateDigest: await handoffHash(candidate) };
}

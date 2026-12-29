'use client';
import { z } from 'zod';
import { eventActorKey, eventActorSchema } from './workbench-shared/lib/event-contracts';
import {
  policyWorkflowPrivacyRevision,
  roleApprovalStorageKey,
  type PolicyWorkflowActorBinding,
} from './role-decision-storage';

export const roleApprovalAttemptSchema = z.strictObject({
  approvalId: z.uuid(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
});
export type RoleApprovalAttempt = z.infer<typeof roleApprovalAttemptSchema>;
export const validRoleApprovalAttempt = (value: unknown): value is RoleApprovalAttempt =>
  roleApprovalAttemptSchema.safeParse(value).success;

function recoverable(actor: PolicyWorkflowActorBinding) {
  const raw = localStorage.getItem(roleApprovalStorageKey);
  if (!raw) return undefined;
  const parsed = z
    .strictObject({ actor: eventActorSchema, value: roleApprovalAttemptSchema })
    .safeParse(JSON.parse(raw));
  if (
    !parsed.success ||
    parsed.data.actor.principalId !== actor.principalId ||
    parsed.data.actor.participantId !== actor.participantId ||
    parsed.data.actor.privacyDomainId !== actor.privacyDomainId
  )
    return undefined;
  return { raw, original: parsed.data.value };
}
export function hasRecoverableRoleApproval(actor: PolicyWorkflowActorBinding) {
  try {
    return Boolean(recoverable(actor));
  } catch {
    return false;
  }
}

/** Clear only a terminal owner decision for the same principal and unchanged record. */
export async function reconcileRoleApproval(
  actor: PolicyWorkflowActorBinding,
  isLeaseHeld: () => boolean,
) {
  if (!isLeaseHeld()) throw new Error('Role decision coordination unavailable');
  const privacy = policyWorkflowPrivacyRevision(),
    saved = recoverable(actor);
  if (!saved) throw new Error('Original approval unavailable');
  const result = await readOriginalRoleApproval(actor, saved.original);
  if (
    !isLeaseHeld() ||
    privacy !== policyWorkflowPrivacyRevision() ||
    localStorage.getItem(roleApprovalStorageKey) !== saved.raw
  )
    throw new Error('Saved decision changed');
  if (result.kind === 'TERMINAL') {
    localStorage.removeItem(roleApprovalStorageKey);
    if (localStorage.getItem(roleApprovalStorageKey) !== null)
      throw new Error('Saved decision could not be cleared');
  }
  return result;
}
/** An unchanged REQUESTED read cannot prove a timed-out decision did not commit. */
export async function readOriginalRoleApproval(
  actor: PolicyWorkflowActorBinding,
  original: RoleApprovalAttempt,
) {
  const response = await fetch(
    `/api/v1/ui/role-workbench?${new URLSearchParams({ detailApprovalId: original.approvalId })}`,
    {
      cache: 'no-store',
      credentials: 'same-origin',
      signal: AbortSignal.timeout(15_000),
    },
  );
  if (!response.ok) throw new Error('Approval owner unavailable');
  const value = z
    .object({
      actor: eventActorSchema,
      approval: z.object({
        approvalRequestId: z.string(),
        candidateDigest: z.string(),
        revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
        state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
        checkerSubjectRef: z.string().nullable(),
        proposal: z.object({ candidateDigest: z.string() }),
      }),
    })
    .parse(await response.json());
  if (
    eventActorKey(value.actor) !== eventActorKey(actor) ||
    value.approval.approvalRequestId !== `urn:openpc:resource:${original.approvalId}` ||
    value.approval.candidateDigest !== original.candidateDigest ||
    value.approval.proposal.candidateDigest !== original.candidateDigest ||
    BigInt(value.approval.revision) < BigInt(original.revision)
  )
    throw new Error('Original approval scope changed');
  const current = await fetch('/api/v1/ui/local-session', {
    cache: 'no-store',
    credentials: 'same-origin',
    signal: AbortSignal.timeout(15_000),
  });
  const session = eventActorSchema
    .extend({
      authenticated: z.literal(true),
      contextMode: z.literal('PARTICIPANT'),
    })
    .parse(current.ok ? await current.json() : undefined);
  if (eventActorKey(session) !== eventActorKey(actor)) throw new Error('Session changed');
  if (value.approval.state === 'REQUESTED')
    return { kind: 'UNKNOWN' as const, revision: value.approval.revision };
  if (BigInt(value.approval.revision) <= BigInt(original.revision))
    throw new Error('Terminal approval revision did not advance');
  if (
    value.approval.state === 'APPROVED' &&
    value.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}`
  )
    return { kind: 'OTHER_CHECKER' as const };
  return { kind: 'TERMINAL' as const, state: value.approval.state };
}

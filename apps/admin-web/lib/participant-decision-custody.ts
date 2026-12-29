'use client';
import { z } from 'zod';
import { eventActorKey, eventActorSchema } from './workbench-shared/lib/event-contracts';
import {
  policyWorkflowPrivacyRevision,
  approvalStorageKey,
  type ApprovalFamily,
  type PolicyWorkflowActorBinding,
} from './participant-decision-storage';

export const participantApprovalAttemptSchema = z.strictObject({
  approvalId: z.uuid(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
});
export type ParticipantApprovalAttempt = z.infer<typeof participantApprovalAttemptSchema>;
export const validParticipantApprovalAttempt = (
  value: unknown,
): value is ParticipantApprovalAttempt => participantApprovalAttemptSchema.safeParse(value).success;

function recoverable(actor: PolicyWorkflowActorBinding, family: ApprovalFamily) {
  const raw = localStorage.getItem(approvalStorageKey(family));
  if (!raw) return undefined;
  const parsed = z
    .strictObject({ actor: eventActorSchema, value: participantApprovalAttemptSchema })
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
export function hasRecoverableParticipantApproval(
  actor: PolicyWorkflowActorBinding,
  family: ApprovalFamily,
) {
  try {
    return Boolean(recoverable(actor, family));
  } catch {
    return false;
  }
}

/** Clear only a terminal owner decision for the same principal and unchanged record. */
export async function reconcileParticipantApproval(
  actor: PolicyWorkflowActorBinding,
  isLeaseHeld: () => boolean,
  family: ApprovalFamily,
) {
  if (!isLeaseHeld()) throw new Error('Group decision coordination unavailable');
  const privacy = policyWorkflowPrivacyRevision(),
    saved = recoverable(actor, family);
  if (!saved) throw new Error('Original approval unavailable');
  const result = await readOriginalParticipantApproval(actor, saved.original, family);
  if (
    !isLeaseHeld() ||
    privacy !== policyWorkflowPrivacyRevision() ||
    localStorage.getItem(approvalStorageKey(family)) !== saved.raw
  )
    throw new Error('Saved decision changed');
  if (result.kind === 'TERMINAL') {
    localStorage.removeItem(approvalStorageKey(family));
    if (localStorage.getItem(approvalStorageKey(family)) !== null)
      throw new Error('Saved decision could not be cleared');
  }
  return result;
}
/** An unchanged REQUESTED read cannot prove a timed-out decision did not commit. */
export async function readOriginalParticipantApproval(
  actor: PolicyWorkflowActorBinding,
  original: ParticipantApprovalAttempt,
  family: ApprovalFamily,
) {
  const response = await fetch(
    `/api/v1/ui/${family}-workbench?${new URLSearchParams(family === 'workload' ? { originalApprovalRequestId: original.approvalId } : { detailApprovalId: original.approvalId })}`,
    {
      cache: 'no-store',
      credentials: 'same-origin',
      signal: AbortSignal.timeout(15_000),
    },
  );
  if (!response.ok) throw new Error('Approval owner unavailable');
  const payload: unknown = await response.json();
  const envelope =
    family === 'workload'
      ? z
          .object({ actor: eventActorSchema, approvals: z.array(z.unknown()).length(1) })
          .parse(payload)
      : undefined;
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
    .parse(envelope ? { actor: envelope.actor, approval: envelope.approvals[0] } : payload);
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

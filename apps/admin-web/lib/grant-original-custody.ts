import { z } from 'zod';
import {
  policyWorkflowPrivacyRevision,
  type PolicyWorkflowActorBinding as ActorBinding,
} from './workbench-shared/components/policy-workflow-storage';
import { verifyPlatformSession } from './verify-platform-session';
const storageKey = 'openpc:grant-workflow:v1';

export const grantOriginalSelector = z
  .strictObject({
    principalId: z.uuid(),
    participantId: z.uuid(),
    privacyDomainId: z.uuid(),
    phase: z.enum(['SUBMIT', 'APPROVE', 'COMMIT']),
    kind: z.enum(['assignment', 'delegation']),
    mutation: z.enum(['CREATE', 'REVOKE', 'NARROW_SCOPE']),
    grantId: z.uuid(),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    expectedRevision: z
      .string()
      .regex(/^(0|[1-9][0-9]{0,19})$/u)
      .refine(
        (value) => /^(0|[1-9][0-9]{0,19})$/u.test(value) && BigInt(value) <= 18446744073709551615n,
      ),
    approvalRequestId: z.uuid().optional(),
  })
  .refine((value) => value.phase === 'SUBMIT' || !!value.approvalRequestId);
export type GrantOriginalSelector = z.infer<typeof grantOriginalSelector>;

export function originalCustodyKey(
  actor: Pick<ActorBinding, 'principalId' | 'participantId' | 'privacyDomainId'>,
) {
  return `${storageKey}:original:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}`;
}
export function sameOriginalOwner(value: GrantOriginalSelector | undefined, actor: ActorBinding) {
  return (
    !!value &&
    value.principalId === actor.principalId &&
    value.participantId === actor.participantId &&
    value.privacyDomainId === actor.privacyDomainId
  );
}
export function readOriginalCustody(actor: ActorBinding): GrantOriginalSelector | undefined {
  const raw = localStorage.getItem(originalCustodyKey(actor));
  if (raw === null) return;
  const value = grantOriginalSelector.parse(JSON.parse(raw));
  if (!sameOriginalOwner(value, actor)) throw new Error('Foreign original selector');
  return value;
}
export function originalQuery(value: GrantOriginalSelector) {
  return {
    originalPrincipalId: value.principalId,
    originalParticipantId: value.participantId,
    originalPrivacyDomainId: value.privacyDomainId,
    originalPhase: value.phase,
    originalKind: value.kind,
    originalMutation: value.mutation,
    originalGrantId: value.grantId,
    originalCandidateDigest: value.candidateDigest,
    originalRevision: value.expectedRevision,
    ...(value.approvalRequestId ? { originalApprovalRequestId: value.approvalRequestId } : {}),
  };
}

/** Retain the exact existing owner selector before a decision is sent. */
export function retainGrantOriginal(actor: ActorBinding, value: GrantOriginalSelector): boolean {
  try {
    const parsed = grantOriginalSelector.parse(value),
      key = originalCustodyKey(actor);
    if (!sameOriginalOwner(parsed, actor) || localStorage.getItem(key) !== null) return false;
    const raw = JSON.stringify(parsed);
    localStorage.setItem(key, raw);
    return localStorage.getItem(key) === raw;
  } catch {
    return false;
  }
}

/** A REQUESTED owner observation remains unresolved even after a transport error. */
export async function reconcileGrantOriginal(
  actor: ActorBinding,
  isLeaseHeld: () => boolean,
  platformSession?: readonly (string | null | undefined)[],
) {
  if (!isLeaseHeld()) throw new Error('Grant coordination unavailable');
  const privacy = policyWorkflowPrivacyRevision();
  const key = originalCustodyKey(actor),
    raw = localStorage.getItem(key);
  if (!raw) throw new Error('Original grant request unavailable');
  const selected = grantOriginalSelector.parse(JSON.parse(raw));
  if (!sameOriginalOwner(selected, actor)) throw new Error('Original actor changed');
  const response = await fetch(
    `/api/v1/ui/grant-workbench?${new URLSearchParams({ ...originalQuery(selected), ...(platformSession ? { mode: 'platform-handoff' } : {}) })}`,
    {
      cache: 'no-store',
      credentials: 'same-origin',
      signal: AbortSignal.timeout(15_000),
    },
  );
  if (!response.ok) throw new Error('Grant owner unavailable');
  const parsed = z
    .object({
      actor: z.object({
        sessionId: z.string(),
        principalId: z.string(),
        participantId: z.string(),
        privacyDomainId: z.string(),
        contextEpoch: z.string(),
      }),
      original: z.object({
        selector: grantOriginalSelector,
        outcome: z.enum(['CONSUMED', 'APPROVED', 'UNRESOLVED']),
        approvalState: z
          .enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED'])
          .optional(),
      }),
    })
    .parse(await response.json());
  const actorKey = (value: ActorBinding) =>
    JSON.stringify([
      value.sessionId,
      value.principalId,
      value.participantId,
      value.privacyDomainId,
      value.contextEpoch,
    ]);
  if (
    actorKey(parsed.actor) !== actorKey(actor) ||
    JSON.stringify(parsed.original.selector) !== JSON.stringify(selected)
  )
    throw new Error('Original grant scope changed');
  if (
    selected.phase === 'APPROVE' &&
    parsed.original.approvalState === 'APPROVED' &&
    (parsed.original.outcome === 'APPROVED' || parsed.original.outcome === 'CONSUMED')
  ) {
    const detail = await fetch(
      `/api/v1/ui/grant-workbench?${new URLSearchParams({ detailApprovalId: selected.approvalRequestId!, ...(platformSession ? { mode: 'platform-handoff' } : {}) })}`,
      {
        cache: 'no-store',
        credentials: 'same-origin',
        signal: AbortSignal.timeout(15_000),
      },
    );
    const checked = z
      .object({
        actor: z.object({
          sessionId: z.string(),
          principalId: z.string(),
          participantId: z.string(),
          privacyDomainId: z.string(),
          contextEpoch: z.string(),
        }),
        approval: z.object({
          approvalRequestId: z.string(),
          candidateDigest: z.string(),
          state: z.literal('APPROVED'),
          checkerSubjectRef: z.string(),
          proposal: z.object({ candidateDigest: z.string() }),
        }),
      })
      .parse(detail.ok ? await detail.json() : undefined);
    if (
      actorKey(checked.actor) !== actorKey(actor) ||
      checked.approval.approvalRequestId !== `urn:openpc:resource:${selected.approvalRequestId}` ||
      checked.approval.candidateDigest !== selected.candidateDigest ||
      checked.approval.proposal.candidateDigest !== selected.candidateDigest ||
      checked.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}`
    )
      throw new Error('Grant approval checker changed');
  }
  if (platformSession) {
    if (
      platformSession[0] !== actor.sessionId ||
      platformSession[2] !== actor.principalId ||
      platformSession[3] !== actor.participantId ||
      (platformSession[4] && platformSession[4] !== actor.privacyDomainId) ||
      platformSession[5] !== actor.contextEpoch
    )
      throw new Error('Platform grant actor changed');
    await verifyPlatformSession(platformSession, AbortSignal.timeout(15_000));
  } else {
    const current = await fetch('/api/v1/ui/local-session', {
      cache: 'no-store',
      credentials: 'same-origin',
      signal: AbortSignal.timeout(15_000),
    });
    const session = z
      .object({
        sessionId: z.string(),
        principalId: z.string(),
        participantId: z.string(),
        privacyDomainId: z.string(),
        contextEpoch: z.string(),
        authenticated: z.literal(true),
        contextMode: z.literal('PARTICIPANT'),
      })
      .parse(current.ok ? await current.json() : undefined);
    if (actorKey(session) !== actorKey(actor)) throw new Error('Grant context changed');
  }
  if (
    !isLeaseHeld() ||
    policyWorkflowPrivacyRevision() !== privacy ||
    localStorage.getItem(key) !== raw
  )
    throw new Error('Grant context or saved original changed');
  if (
    selected.phase === 'APPROVE' &&
    parsed.original.approvalState === 'APPROVED' &&
    (parsed.original.outcome === 'APPROVED' || parsed.original.outcome === 'CONSUMED')
  ) {
    localStorage.removeItem(key);
    if (localStorage.getItem(key) !== null) throw new Error('Grant original could not be cleared');
  }
  return {
    selector: selected,
    outcome:
      selected.phase === 'APPROVE' && parsed.original.approvalState !== 'APPROVED'
        ? ('UNRESOLVED' as const)
        : parsed.original.outcome,
  };
}

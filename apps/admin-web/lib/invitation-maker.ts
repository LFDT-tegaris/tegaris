import { z } from 'zod';
import { savedInvitationReview } from './workbench-shared/lib/invitation-workflow';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const invitationReviewKey = 'openpc:invitation-workflow:v1',
  invitationMakerPendingKey = 'openpc:invitation-maker-attempt:v1',
  invitationSecretKey = 'openpc:invitation-secret:v1';
export const invitationMakerPending = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARE', 'SUBMIT', 'COMMIT']),
    invitationId: z.uuidv7(),
    candidateDigest: digest.optional(),
    approvalRequestId: z.uuid().optional(),
  })
  .refine((value) =>
    value.phase === 'PREPARE'
      ? value.candidateDigest === undefined && value.approvalRequestId === undefined
      : value.phase === 'SUBMIT'
        ? value.candidateDigest !== undefined
        : value.candidateDigest !== undefined && value.approvalRequestId !== undefined,
  );
export const invitationSecret = z.strictObject({
  actor: simulationActor,
  invitationId: z.uuidv7(),
  digest,
  raw: z.string().regex(/^[A-Za-z0-9_-]{43}$/u),
  completion: z
    .strictObject({
      participantId: z.uuid(),
      privacyDomainId: z.uuid(),
      tokenVersion: z.string().regex(/^[1-9][0-9]*$/u),
      expiresAt: z.iso.datetime(),
    })
    .optional(),
});
export type InvitationReview = z.infer<typeof savedInvitationReview>;
export type InvitationMakerPending = z.infer<typeof invitationMakerPending>;
const envelope = z.object({ actor: simulationActor, value: savedInvitationReview });
export function readInvitationReview(
  actor: SimulationActor,
): { state: 'empty' } | { state: 'conflict' } | { state: 'saved'; value: InvitationReview } {
  try {
    const raw = localStorage.getItem(invitationReviewKey);
    if (raw === null) return { state: 'empty' };
    const value = envelope.safeParse(JSON.parse(raw));
    if (!value.success || !sameSimulationActor(value.data.actor, actor))
      return { state: 'conflict' };
    return { state: 'saved', value: value.data.value };
  } catch {
    return { state: 'conflict' };
  }
}
export function saveInvitationReview(
  actor: SimulationActor,
  next: InvitationReview,
  expected?: InvitationReview,
) {
  try {
    const current = readInvitationReview(actor);
    if (
      current.state === 'conflict' ||
      (expected
        ? current.state !== 'saved' ||
          JSON.stringify(current.value) !== JSON.stringify(savedInvitationReview.parse(expected))
        : current.state !== 'empty')
    )
      return false;
    const saved = JSON.stringify({ actor, value: savedInvitationReview.parse(next) });
    localStorage.setItem(invitationReviewKey, saved);
    return localStorage.getItem(invitationReviewKey) === saved;
  } catch {
    return false;
  }
}
export function clearInvitationReview(actor: SimulationActor, expected: InvitationReview) {
  try {
    const current = readInvitationReview(actor);
    if (
      current.state !== 'saved' ||
      JSON.stringify(current.value) !== JSON.stringify(savedInvitationReview.parse(expected))
    )
      return false;
    localStorage.removeItem(invitationReviewKey);
    return localStorage.getItem(invitationReviewKey) === null;
  } catch {
    return false;
  }
}

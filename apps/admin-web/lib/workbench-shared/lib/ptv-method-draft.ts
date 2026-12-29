import { z } from 'zod';
import { ptvRecipientPolicySchema } from '../../../../../services/control-api/src/configuration/ptv/recipient-policy';
/** Editable line-list drafts may contain a trailing blank line. Only the
 * normalized, strict owning policy contract goes into review and signing. */
export const ptvRecipientDraftSchema = z.strictObject({
  version: z.union([z.literal(1), z.literal(2)]),
  requiredRoles: z.array(z.string()),
  blockedSubjects: z.array(
    z.union([
      z.strictObject({ kind: z.literal('HUMAN'), identitySubjectId: z.string() }),
      z.strictObject({ kind: z.literal('WORKLOAD'), workloadId: z.string() }),
    ]),
  ),
  maximumAdditionalRecipients: z.number(),
  namedSet: z
    .strictObject({
      ownerParticipantId: z.string(),
      setId: z.string(),
      version: z.string(),
      digest: z.string(),
    })
    .nullable(),
});
export function ptvCandidateReviewState(candidate: Record<string, unknown>) {
  if (candidate.ptvRecipientPolicy === undefined || candidate.ptvRecipientPolicy === null)
    return 'ready';
  const policy = ptvRecipientDraftSchema.safeParse(candidate.ptvRecipientPolicy);
  return !policy.success ? 'invalid' : policy.data.namedSet !== null ? 'named-set' : 'ready';
}
export function normalizePtvRecipientDraft(value: unknown) {
  const draft = ptvRecipientDraftSchema.parse(value);
  return ptvRecipientPolicySchema.parse({
    ...draft,
    requiredRoles: draft.requiredRoles.map((value) => value.trim()).filter(Boolean),
    blockedSubjects: draft.blockedSubjects.filter(
      (subject) =>
        (subject.kind === 'HUMAN' ? subject.identitySubjectId : subject.workloadId).trim().length >
        0,
    ),
  });
}

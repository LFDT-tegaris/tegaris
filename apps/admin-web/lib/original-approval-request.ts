import { z } from 'zod';

const disposition = z.discriminatedUnion('state', [
  z.object({ state: z.literal('FOUND'), approvalId: z.uuidv7(), canContinue: z.literal(false) }),
  z.object({
    state: z.enum(['NOT_OBSERVED', 'STAGED', 'EXPIRED_UNUSED', 'DIGEST_CONFLICT', 'UNKNOWN']),
    canContinue: z.boolean(),
  }),
]);

export async function readOriginalApprovalRequest(
  post: (body: unknown) => Promise<unknown>,
  original: { reviewToken: string; checkerId?: string },
) {
  if (!original.checkerId) throw Error('Original checker unavailable');
  return disposition.parse(
    await post({
      command: 'CHECK_APPROVAL_REQUEST',
      reviewToken: original.reviewToken,
      checkerId: original.checkerId,
    }),
  );
}

export type OriginalApprovalDisposition = Awaited<ReturnType<typeof readOriginalApprovalRequest>>;

export const originalApprovalMessage = {
  NOT_OBSERVED: 'The owner has no approval recorded for this request yet.',
  STAGED: 'The owner saved the candidate and has no approval recorded for it yet.',
  EXPIRED_UNUSED: 'The owner confirmed that the candidate expired without an approval.',
  DIGEST_CONFLICT:
    'The owner confirmed that this request cannot be staged because an identical candidate was already completed.',
  UNKNOWN: 'The owner could not confirm the exact outcome. Keep the saved request and check again.',
};

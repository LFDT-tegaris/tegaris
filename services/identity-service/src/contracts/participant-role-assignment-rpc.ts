import { z } from 'zod';

/** The narrow internal issuer receives only references to an existing approved candidate. */
export const signParticipantRoleAssignmentRequest = z.strictObject({
  sessionToken: z.string().min(1).max(512),
  privacyDomainId: z.uuidv7(),
  assignmentId: z.uuidv7(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  approvalRequestId: z.uuidv7(),
});

export type SignParticipantRoleAssignmentRequest = z.infer<
  typeof signParticipantRoleAssignmentRequest
>;

export interface SignedParticipantRoleAssignment {
  readonly semanticCbor: Buffer;
  readonly coseSign1: Buffer;
  readonly signerKeyDigest: Buffer;
}

import { z } from 'zod';
import { onboardingOperations } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { initialParticipantAdministrationActions } from '../../../identity-service/src/domain/platform-provisioning-policy.js';

/** SET-PARTICIPANT_FIRST_ADMIN_INVITE_TTL: governed Participant configuration, in milliseconds. */
export const firstAdminInviteTtl = z.number().int().min(900_000).max(604_800_000);
export const defaultFirstAdminInviteTtlMs = 86_400_000;

/** The invitation binds this effective value at issuance; it cannot select a separate lifetime. */
export const participantBootstrapConfiguration = z.strictObject({
  'participant.first_admin_invite_ttl': firstAdminInviteTtl.default(defaultFirstAdminInviteTtlMs),
});

const recipientEmail = z
  .string()
  .trim()
  .pipe(z.email().max(254))
  .transform((value) => value.toLowerCase());
const secondAdministrator = z.strictObject({
  invitationId: z.uuid(),
  authorityEnvelopeId: z.uuid(),
  assignmentId: z.uuid(),
  displayName: z.string().trim().min(1).max(160),
  recipientEmail,
  tokenDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
});

export const firstAdministratorProposal = z
  .strictObject({
    invitationId: z.uuid(),
    mandateId: z.uuid(),
    privacyDomainId: z.uuid(),
    roleId: z.uuidv7(),
    authorityEnvelopeId: z.uuid(),
    assignmentId: z.uuid(),
    displayName: z.string().trim().min(1).max(160),
    recipientIssuer: z.url(),
    recipientSubject: z.string().min(1).max(255).optional(),
    recipientEmail: recipientEmail.optional(),
    recipientAudience: z.string().min(1).max(255),
    tokenDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    actionIntentIds: z
      .array(z.string().regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u))
      .min(1)
      .max(256)
      .refine((values) => new Set(values).size === values.length, 'duplicate capability'),
    administrationRoot: z
      .strictObject({
        envelopeId: z.uuidv7(),
        foundationPolicyDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
        validUntil: z.iso.datetime(),
      })
      .optional(),
    configuration: participantBootstrapConfiguration,
    secondAdministrator: secondAdministrator.optional(),
  })
  .superRefine((value, context) => {
    const invalidRecipient =
      (value.recipientSubject === undefined) === (value.recipientEmail === undefined);
    const second = value.secondAdministrator;
    const duplicate =
      second &&
      (value.recipientEmail === undefined ||
        value.recipientEmail === second.recipientEmail ||
        value.invitationId === second.invitationId ||
        value.authorityEnvelopeId === second.authorityEnvelopeId ||
        (value.administrationRoot !== undefined &&
          [value.authorityEnvelopeId, second.authorityEnvelopeId].includes(
            value.administrationRoot.envelopeId,
          )) ||
        value.assignmentId === second.assignmentId ||
        value.tokenDigest === second.tokenDigest);
    if (invalidRecipient || duplicate)
      context.addIssue({
        code: 'custom',
        message: 'Invalid initial administrator recipients',
      });
  });

/** New Participant creation always nominates two distinct administrators. */
export const twoInitialAdministratorsProposal = firstAdministratorProposal.refine(
  (value) =>
    value.recipientEmail !== undefined &&
    value.secondAdministrator !== undefined &&
    value.administrationRoot !== undefined &&
    value.actionIntentIds.length === initialParticipantAdministrationActions.length &&
    initialParticipantAdministrationActions.every((action) =>
      value.actionIntentIds.includes(action),
    ),
  'Two initial administrators and the complete initial administration capability set are required',
);

export type FirstAdministratorProposal = z.infer<typeof firstAdministratorProposal>;
export const participantBootstrapChange = z.strictObject({
  participantId: z.uuid(),
  mandateId: z.uuid(),
  invitationId: z.uuid(),
  custodyGeneration: z.string().regex(/^[1-9][0-9]*$/u),
  tokenVersion: z.string().regex(/^[1-9][0-9]*$/u),
  expectedRevision: z.string().regex(/^[1-9][0-9]*$/u),
  idempotencyKey: z.string().min(16).max(128),
  change: z.discriminatedUnion('mutation', [
    z.strictObject({
      mutation: z.literal('ROTATE'),
      tokenDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    }),
    z.strictObject({ mutation: z.literal('REVOKE') }),
  ]),
});
export type ParticipantBootstrapChange = z.infer<typeof participantBootstrapChange>;
export const participantBootstrapChangeOperations = {
  ROTATE: onboardingOperations.rotateInitialAdministrator,
  REVOKE: onboardingOperations.revokeInitialAdministrator,
} as const;
export interface ParticipantBootstrapReadback {
  readonly participantId: string;
  readonly mandateId: string;
  readonly invitationId: string;
  readonly custodyGeneration: string;
  readonly tokenVersion: string;
  readonly revision: string;
  readonly privacyDomainId: string;
  readonly makerPrincipalId: string;
  readonly checkerPrincipalId: string;
  readonly state:
    'ACTIVE' | 'CLAIM_PENDING' | 'ACCEPTED' | 'EXPIRED' | 'CANCELLED' | 'RECOVERY_REQUIRED';
  readonly expiresAt: string;
  readonly operationId: string;
}
export const participantBootstrapCreate = z.strictObject({
  participantId: z.uuid(),
  displayName: z.string().min(1).max(160),
  idempotencyKey: z.string().min(1).max(256),
  firstAdministrator: twoInitialAdministratorsProposal,
});
export interface ParticipantBootstrapProposalReadback {
  readonly progress?: readonly {
    invitationId: string;
    state: string;
    tokenVersion: string;
    expiresAt: string;
  }[];
  readonly encryptedReview?: string | null;
  readonly approvalRequestId?: string | null;
  readonly candidate: z.infer<typeof participantBootstrapCreate> | ParticipantBootstrapChange;
  readonly candidateDigest: string;
  readonly state: string;
  readonly expiresAt: string;
  readonly operationId: string | null;
  readonly result: unknown;
}

import { z } from 'zod';
import {
  onboardingActions,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { operationDefaults, type OperationContract } from './catalog.js';

const tokenDigest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const ttlSeconds = z.number().int().min(900).max(604800);
const invitation = { invitationId: z.uuidv7() };
export const invitationRoleSnapshotSchema = z.strictObject({
  roleId: z.uuidv7(),
  roleName: z.string().trim().min(1).max(160),
  roleRevision: z.string().regex(/^[1-9][0-9]*$/u),
  actionIntentIds: z.array(z.string()).max(256),
  permissionOperationIds: z.array(z.string().min(1).max(256)).min(1).max(256).optional(),
  administrationRootId: z.uuidv7(),
  administrationRootDigest: tokenDigest,
  privacyDomainId: z.uuidv7(),
  validUntil: z.iso.datetime(),
});
export type InvitationRoleSnapshot = z.infer<typeof invitationRoleSnapshotSchema>;

/** Token bytes never enter a candidate, an idempotency result, evidence or the outbox. */
export const invitationChangeSchema = z
  .discriminatedUnion('mutation', [
    z.strictObject({
      ...invitation,
      mutation: z.literal('CREATE'),
      displayName: z.string().trim().min(1).max(160),
      recipientSubject: z.string().min(1).max(255).optional(),
      recipientEmail: z
        .string()
        .trim()
        .pipe(z.email().max(254))
        .transform((value) => value.toLowerCase())
        .optional(),
      intendedRoleId: z.uuidv7().optional(),
      tokenDigest,
      ttlSeconds: ttlSeconds.default(86400),
    }),
    z.strictObject({
      ...invitation,
      mutation: z.literal('RESEND'),
      tokenDigest,
      ttlSeconds,
    }),
    z.strictObject({ ...invitation, mutation: z.literal('REVOKE') }),
  ])
  .refine(
    (value) =>
      value.mutation !== 'CREATE' ||
      (value.recipientSubject === undefined) !== (value.recipientEmail === undefined),
    'Choose exactly one recipient identity',
  );
export const invitationCandidateSchema = z.strictObject({
  change: invitationChangeSchema,
  expectedRevision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  // These come from the configured OIDC client, never from a public command.
  issuer: z.url(),
  audience: z.string().min(1).max(256),
  roleSnapshot: invitationRoleSnapshotSchema.optional(),
});
export type InvitationCandidate = z.infer<typeof invitationCandidateSchema>;
export const invitationOperationIds = {
  CREATE: onboardingOperations.createInvitation,
  RESEND: onboardingOperations.resendInvitation,
  REVOKE: onboardingOperations.revokeInvitation,
} as const;
export function invitationAction(candidate: InvitationCandidate) {
  return candidate.change.mutation === 'CREATE'
    ? onboardingActions.createMember
    : onboardingActions.updateParticipant;
}
export const invitationOperations = Object.entries(invitationOperationIds).map(
  ([mutation, id]) => ({
    id,
    requestType: 'ParticipantInvitationChange',
    responseType: 'ParticipantInvitation',
    stateMachine: 'PARTICIPANT_INVITATION',
    allowedFromStates: mutation === 'CREATE' ? [] : ['PENDING', 'EXPIRED'],
    successStates: [mutation === 'REVOKE' ? 'REVOKED' : 'PENDING'],
    actionIntentId:
      mutation === 'CREATE' ? onboardingActions.createMember : onboardingActions.updateParticipant,
    webauthnStepUpRequired: true,
    makerCheckerRequired: true,
    ...operationDefaults,
  }),
) satisfies readonly OperationContract[];

import { z } from 'zod';
const ref = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const common = {
  purpose: z.string().trim().min(1).max(256),
  caseReference: z.string().trim().min(1).max(256),
};
export const protectedProofInput = z.union([
  z.strictObject({ ...common, evidenceId: ref, retainUntil: z.iso.datetime({ precision: 6 }) }),
  z.strictObject({ ...common, objectRef: ref, expiresAt: z.iso.datetime({ precision: 6 }) }),
]);
export const protectedProofSource = z
  .object({
    evidenceId: ref,
    occurrenceId: z.uuidv7(),
    operationId: z.uuidv7(),
    sourceReceiptDigest: digest,
    proofDigest: digest,
    assertionDigest: digest,
    signatureDigest: digest,
    signerKeyDigest: digest,
    occurredAt: z.iso.datetime({ precision: 6 }),
    materialType: z.literal('IDENTITY_SIGNED_AUTHORIZATION_ASSERTION'),
    evidenceClass: z.literal('AUTHENTICATION'),
    sourceFormat: z.literal('IDENTITY_RUNTIME_ASSERTION_3002_2_13'),
    occurrenceIntegrity: z.literal('CONTROL_DATABASE_IMMUTABLE'),
    proofIntegrity: z.literal('IDENTITY_COSE_ED25519'),
    finality: z.literal('NOT_APPLICABLE'),
    authorityEffect: z.literal('NONE'),
  })
  .strict();
export const protectedObjectBinding = z
  .object({
    objectRef: ref,
    objectVersion: z.literal('1'),
    objectDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    source: protectedProofSource,
  })
  .strict();
export function isProtectedProofKind(
  kind: string,
): kind is 'protected-proof-retention' | 'protected-proof-access' {
  return kind === 'protected-proof-retention' || kind === 'protected-proof-access';
}

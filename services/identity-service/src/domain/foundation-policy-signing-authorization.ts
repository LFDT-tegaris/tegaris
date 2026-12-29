import { z } from 'zod';
import definition from '../../../../schemas/canonical/foundation-policy-signing-authorization-v1.json' with { type: 'json' };
import {
  encodeCbor,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import {
  foundationPolicySigningAuthorizationDefaultLifetimeMs,
  foundationPolicySigningAuthorizationMaxLifetimeMs,
} from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { foundationPolicySchema, type FoundationPolicy } from './foundation-policy.js';
import { signedDefinitionRegistration } from './signed-definition-registration.js';

const { digest: definitionDigest, context } = signedDefinitionRegistration(definition);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
/** Local operators may shorten the authorization lifetime; the security ceiling stays fixed. */
export function foundationPolicySigningLifetimeMs(value?: string): number {
  if (value === undefined) return foundationPolicySigningAuthorizationDefaultLifetimeMs;
  if (!/^[1-9][0-9]*$/u.test(value)) throw new Error('Invalid foundation policy signing lifetime');
  const lifetime = Number(value);
  if (
    !Number.isSafeInteger(lifetime) ||
    lifetime > foundationPolicySigningAuthorizationMaxLifetimeMs
  )
    throw new Error('Invalid foundation policy signing lifetime');
  return lifetime;
}
export const foundationPolicySigningAuthorizationSchema = z
  .strictObject({
    installationId: z.uuidv7(),
    policyId: z.uuidv7(),
    predecessorDigest: digest,
    candidateDigest: digest,
    approvalRequestId: z.uuidv7(),
    makerPrincipalId: z.uuidv7(),
    checkerPrincipalId: z.uuidv7(),
    expiresAtMs: z.number().int().positive().safe(),
  })
  .refine((value) => value.makerPrincipalId !== value.checkerPrincipalId);
export type FoundationPolicySigningAuthorization = z.infer<
  typeof foundationPolicySigningAuthorizationSchema
>;

export function encodeFoundationPolicySigningAuthorization(
  input: FoundationPolicySigningAuthorization,
): Buffer {
  const value = foundationPolicySigningAuthorizationSchema.parse(input);
  return encodeCbor(
    new Map<number, CborValue>([
      [0, definitionDigest],
      [1, value.installationId],
      [2, value.policyId],
      [3, value.predecessorDigest],
      [4, value.candidateDigest],
      [5, value.approvalRequestId],
      [6, value.makerPrincipalId],
      [7, value.checkerPrincipalId],
      [8, value.expiresAtMs],
    ]),
  );
}

export function signFoundationPolicySigningAuthorization(
  input: FoundationPolicySigningAuthorization,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  return signConsumerCose(
    context,
    privateKey,
    publicKey,
    encodeFoundationPolicySigningAuthorization(input),
  );
}

/** The signer accepts only the exact policy in a fresh Identity-authorized approval. */
export function verifyFoundationPolicySigningAuthorization(
  input: FoundationPolicySigningAuthorization,
  policy: FoundationPolicy,
  publicKey: Buffer,
  signature: Buffer,
  nowMs: number,
): boolean {
  try {
    const authorization = foundationPolicySigningAuthorizationSchema.parse(input);
    const candidate = foundationPolicySchema.parse(policy);
    return (
      Number.isSafeInteger(nowMs) &&
      authorization.expiresAtMs > nowMs &&
      authorization.expiresAtMs <= nowMs + foundationPolicySigningAuthorizationMaxLifetimeMs &&
      authorization.installationId === candidate.installationId &&
      authorization.predecessorDigest === candidate.predecessorDigest &&
      authorization.candidateDigest === canonicalAuthorizationDigest(candidate) &&
      verifyConsumerCose(
        context,
        publicKey,
        encodeFoundationPolicySigningAuthorization(authorization),
        signature,
      )
    );
  } catch {
    return false;
  }
}

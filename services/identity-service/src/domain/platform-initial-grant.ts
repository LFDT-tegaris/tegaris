import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
  decodeCbor,
  encodeCbor,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import { canonicalDefinitionJson } from '../../../../packages/security-kernel/src/business-transition/definition.js';
import { evidenceKeyId } from '../../../../packages/security-kernel/src/business-transition/cose.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';
import { isCanonicalP256Spki } from './local-p256-key.js';
import {
  platformProvisioningResourceScope,
  platformSuperAdminAuthority,
} from './platform-provisioning-scope.js';

const definition = {
  name: 'pc.local.initial-platform-operator-grant',
  version: 2,
  schemaId: 25001,
  purpose: 'pc.local.initial-platform-operator-grant.v2',
  purposeCode: 1001,
  fields: [
    'installationId',
    'installationDigest',
    'policyDigest',
    'confirmationDigest',
    'platformContextId',
    'participantId',
    'privacyDomainId',
    'principalId',
    'credentialId',
    'envelopeId',
    'assignmentId',
    'actionIntentIds',
    'resourceScope',
    'validFromMs',
    'validUntilMs',
    'signerKeyId',
    'participantEpoch',
    'principalEpoch',
    'credentialEpoch',
    'platformAuthorityEpoch',
    'authorityClass',
  ],
} as const;
const definitionDigest = createHash('sha256').update(canonicalDefinitionJson(definition)).digest();
const coseContext = {
  contentType: 'application/pc+cbor',
  schemaId: definition.schemaId,
  schemaVersion: definition.version,
  purposeCode: definition.purposeCode,
  signatureProfileVersion: 2,
  externalAadHex: Buffer.from(definition.purpose, 'utf8').toString('hex'),
};
const hash = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const initialPlatformGrantSchema = z
  .strictObject({
    installationId: z.uuidv7(),
    installationDigest: hash,
    policyDigest: hash,
    confirmationDigest: hash,
    platformContextId: z.uuidv7(),
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    principalId: z.uuidv7(),
    credentialId: z.uuidv7(),
    envelopeId: z.uuidv7(),
    assignmentId: z.uuidv7(),
    actionIntentIds: z
      .array(z.string().regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u))
      .min(1)
      .max(256),
    resourceScope: z.literal(platformProvisioningResourceScope),
    validFromMs: z.number().int().nonnegative().safe(),
    validUntilMs: z.number().int().positive().safe(),
    signerKeyId: hash,
    participantEpoch: z.literal('1'),
    principalEpoch: z.literal('1'),
    credentialEpoch: z.string().regex(/^[1-9][0-9]{0,19}$/u),
    platformAuthorityEpoch: z.literal('1'),
    authorityClass: z.literal(platformSuperAdminAuthority),
  })
  .superRefine((value, context) => {
    if (
      value.validUntilMs <= value.validFromMs ||
      value.actionIntentIds.some(
        (action, index) => index > 0 && action <= value.actionIntentIds[index - 1]!,
      )
    )
      context.addIssue({ code: 'custom', message: 'Invalid initial Platform grant' });
  });
export type InitialPlatformGrant = z.infer<typeof initialPlatformGrantSchema>;
const uuid = (value: string) => Buffer.from(value.replaceAll('-', ''), 'hex');
const digest = (value: string) => Buffer.from(value.slice(7), 'hex');

export function encodeInitialPlatformGrant(input: InitialPlatformGrant): Buffer {
  const value = initialPlatformGrantSchema.parse(input);
  return encodeCbor(
    new Map<number, CborValue>([
      [0, definitionDigest],
      [1, uuid(value.installationId)],
      [2, digest(value.installationDigest)],
      [3, digest(value.policyDigest)],
      [4, digest(value.confirmationDigest)],
      [5, uuid(value.platformContextId)],
      [6, uuid(value.participantId)],
      [7, uuid(value.privacyDomainId)],
      [8, uuid(value.principalId)],
      [9, uuid(value.credentialId)],
      [10, uuid(value.envelopeId)],
      [11, uuid(value.assignmentId)],
      [12, value.actionIntentIds],
      [13, value.resourceScope],
      [14, value.validFromMs],
      [15, value.validUntilMs],
      [16, digest(value.signerKeyId)],
      [17, BigInt(value.participantEpoch)],
      [18, BigInt(value.principalEpoch)],
      [19, BigInt(value.credentialEpoch)],
      [20, BigInt(value.platformAuthorityEpoch)],
      [21, value.authorityClass],
    ]),
  );
}

/** Decode only the canonical, signed local grant form. */
export function decodeInitialPlatformGrant(payload: Buffer): InitialPlatformGrant {
  const value = decodeCbor(payload);
  if (
    !(value instanceof Map) ||
    value.size !== 22 ||
    !Buffer.isBuffer(value.get(0)) ||
    !value.get(0).equals(definitionDigest)
  )
    throw new Error('Invalid initial Platform grant');
  const uuidText = (index: number) => {
    const raw: unknown = value.get(index);
    if (!Buffer.isBuffer(raw) || raw.length !== 16)
      throw new Error('Invalid initial Platform grant');
    const hex = raw.toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  };
  const digestText = (index: number) => {
    const raw: unknown = value.get(index);
    if (!Buffer.isBuffer(raw) || raw.length !== 32)
      throw new Error('Invalid initial Platform grant');
    return `sha256:${raw.toString('hex')}`;
  };
  const time = (index: number) => {
    const raw: unknown = value.get(index);
    if (typeof raw !== 'bigint' || raw < 0n || raw > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error('Invalid initial Platform grant');
    return Number(raw);
  };
  const parsed = initialPlatformGrantSchema.parse({
    installationId: uuidText(1),
    installationDigest: digestText(2),
    policyDigest: digestText(3),
    confirmationDigest: digestText(4),
    platformContextId: uuidText(5),
    participantId: uuidText(6),
    privacyDomainId: uuidText(7),
    principalId: uuidText(8),
    credentialId: uuidText(9),
    envelopeId: uuidText(10),
    assignmentId: uuidText(11),
    actionIntentIds: value.get(12),
    resourceScope: value.get(13),
    validFromMs: time(14),
    validUntilMs: time(15),
    signerKeyId: digestText(16),
    participantEpoch: String(value.get(17)),
    principalEpoch: String(value.get(18)),
    credentialEpoch: String(value.get(19)),
    platformAuthorityEpoch: String(value.get(20)),
    authorityClass: value.get(21),
  });
  if (!encodeInitialPlatformGrant(parsed).equals(payload))
    throw new Error('Noncanonical initial Platform grant');
  return parsed;
}

export function signInitialPlatformGrant(
  value: InitialPlatformGrant,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  if (!isCanonicalP256Spki(publicKey) || value.signerKeyId !== evidenceKeyId(publicKey))
    throw new Error('Initial Platform grant key mismatch');
  return signConsumerCose(coseContext, privateKey, publicKey, encodeInitialPlatformGrant(value));
}

export function verifyInitialPlatformGrant(
  value: InitialPlatformGrant,
  publicKey: Buffer,
  cose: Buffer,
): boolean {
  try {
    return (
      isCanonicalP256Spki(publicKey) &&
      value.signerKeyId === evidenceKeyId(publicKey) &&
      verifyConsumerCose(coseContext, publicKey, encodeInitialPlatformGrant(value), cose)
    );
  } catch {
    return false;
  }
}

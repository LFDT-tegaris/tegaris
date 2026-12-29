import { createHash } from 'node:crypto';
import { z } from 'zod';
import definition from '../../../../schemas/canonical/platform-super-admin-grant-v3.json' with { type: 'json' };
import schemaRegistry from '../../../../schemas/json/schema-identity-registry.json' with { type: 'json' };
import { canonicalDefinitionJson } from '../../../../packages/security-kernel/src/business-transition/definition.js';
import { evidenceKeyId } from '../../../../packages/security-kernel/src/business-transition/cose.js';
import {
  decodeCbor,
  encodeCbor,
  MAX_UINT64,
  type CborValue,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import {
  signConsumerCose,
  verifyConsumerCose,
} from '../../../../packages/security-kernel/src/fact-consumer/cose-framing.js';
import { isCanonicalP256Spki } from './local-p256-key.js';
import { platformSuperAdminAuthority } from './platform-provisioning-scope.js';

const definitionDigest = createHash('sha256').update(canonicalDefinitionJson(definition)).digest();
const registrations = schemaRegistry.entries.filter(
  (entry) =>
    entry.schemaId === definition.schemaId && entry.schemaVersion === definition.schemaVersion,
);
const registration = registrations[0];
if (
  registrations.length !== 1 ||
  !registration ||
  registration.typeName !== definition.typeName ||
  registration.ownerLane !== definition.ownerLane ||
  registration.purpose !== definition.purpose ||
  schemaRegistry.entries.some(
    (entry) =>
      entry.schemaId === definition.schemaId &&
      (entry.typeName !== definition.typeName || entry.purpose !== definition.purpose),
  ) ||
  schemaRegistry.entries.some(
    (entry) =>
      'purposeCode' in entry &&
      entry.purposeCode === definition.purposeCode &&
      entry.schemaId !== definition.schemaId,
  ) ||
  !('purposeCode' in registration) ||
  registration.purposeCode !== definition.purposeCode ||
  !('schemaDigest' in registration) ||
  registration.schemaDigest !== `sha256:${definitionDigest.toString('hex')}`
)
  throw new Error('Platform super-admin grant schema registration mismatch');

const coseContext = {
  contentType: 'application/pc+cbor',
  schemaId: definition.schemaId,
  schemaVersion: Number(definition.schemaVersion.split('.')[0]),
  purposeCode: definition.purposeCode,
  signatureProfileVersion: 2,
  externalAadHex: Buffer.from(definition.purpose, 'utf8').toString('hex'),
};
const id = z.uuidv7().refine((value) => value === value.toLowerCase());
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const epoch = z
  .string()
  .regex(/^[1-9][0-9]{0,19}$/u)
  .refine((value) => BigInt(value) <= MAX_UINT64);

/** This signed class describes Platform administration, never Participant or runtime access. */
export const platformSuperAdminGrantSchema = z
  .strictObject({
    installationId: id,
    installationDigest: digest,
    confirmationDigest: digest,
    provisioningPolicyDigest: digest,
    platformContextId: id,
    participantId: id,
    privacyDomainId: id,
    principalId: id,
    credentialId: id,
    envelopeId: id,
    assignmentId: id,
    authorityClass: z.literal(platformSuperAdminAuthority),
    validFromMs: z.number().int().nonnegative().safe(),
    validUntilMs: z.number().int().positive().safe(),
    signerKeyId: digest,
    participantEpoch: epoch,
    principalEpoch: epoch,
    credentialEpoch: epoch,
    platformAuthorityEpoch: epoch,
  })
  .refine((grant) => grant.validUntilMs > grant.validFromMs, 'Invalid Platform grant validity');

export type PlatformSuperAdminGrant = z.infer<typeof platformSuperAdminGrantSchema>;
const digestBytes = (value: string) => Buffer.from(value.slice(7), 'hex');

export function encodePlatformSuperAdminGrant(input: PlatformSuperAdminGrant): Buffer {
  const grant = platformSuperAdminGrantSchema.parse(input);
  return encodeCbor(
    new Map<number, CborValue>([
      [1, definition.purpose],
      [2, definition.schemaId],
      [3, definition.schemaVersion],
      [4, definitionDigest],
      [5, grant.installationId],
      [6, digestBytes(grant.installationDigest)],
      [7, digestBytes(grant.confirmationDigest)],
      [8, grant.platformContextId],
      [9, grant.participantId],
      [10, grant.privacyDomainId],
      [11, grant.principalId],
      [12, grant.credentialId],
      [13, grant.envelopeId],
      [14, grant.assignmentId],
      [15, grant.authorityClass],
      [16, grant.validFromMs],
      [17, grant.validUntilMs],
      [18, digestBytes(grant.signerKeyId)],
      [19, BigInt(grant.participantEpoch)],
      [20, BigInt(grant.principalEpoch)],
      [21, BigInt(grant.credentialEpoch)],
      [22, BigInt(grant.platformAuthorityEpoch)],
      [23, digestBytes(grant.provisioningPolicyDigest)],
    ]),
  );
}

export function decodePlatformSuperAdminGrant(payload: Buffer): PlatformSuperAdminGrant {
  const value = decodeCbor(payload);
  if (
    !(value instanceof Map) ||
    value.size !== 23 ||
    value.get(1) !== definition.purpose ||
    value.get(2) !== BigInt(definition.schemaId) ||
    value.get(3) !== definition.schemaVersion ||
    !Buffer.isBuffer(value.get(4)) ||
    !value.get(4).equals(definitionDigest)
  )
    throw new Error('Invalid Platform super-admin grant');
  const hash = (key: number) => {
    const bytes = value.get(key);
    if (!Buffer.isBuffer(bytes) || bytes.length !== 32) throw new Error('Invalid grant digest');
    return `sha256:${bytes.toString('hex')}`;
  };
  const time = (key: number) => {
    const number = value.get(key);
    if (typeof number !== 'bigint' || number < 0n || number > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error('Invalid grant time');
    return Number(number);
  };
  const grant = platformSuperAdminGrantSchema.parse({
    installationId: value.get(5),
    installationDigest: hash(6),
    confirmationDigest: hash(7),
    platformContextId: value.get(8),
    participantId: value.get(9),
    privacyDomainId: value.get(10),
    principalId: value.get(11),
    credentialId: value.get(12),
    envelopeId: value.get(13),
    assignmentId: value.get(14),
    authorityClass: value.get(15),
    validFromMs: time(16),
    validUntilMs: time(17),
    signerKeyId: hash(18),
    participantEpoch: String(value.get(19)),
    principalEpoch: String(value.get(20)),
    credentialEpoch: String(value.get(21)),
    platformAuthorityEpoch: String(value.get(22)),
    provisioningPolicyDigest: hash(23),
  });
  if (!encodePlatformSuperAdminGrant(grant).equals(payload)) throw new Error('Noncanonical grant');
  return grant;
}

export function signPlatformSuperAdminGrant(
  grant: PlatformSuperAdminGrant,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  if (!isCanonicalP256Spki(publicKey) || grant.signerKeyId !== evidenceKeyId(publicKey))
    throw new Error('Platform super-admin signing key mismatch');
  return signConsumerCose(coseContext, privateKey, publicKey, encodePlatformSuperAdminGrant(grant));
}

export function verifyPlatformSuperAdminGrant(
  grant: PlatformSuperAdminGrant,
  publicKey: Buffer,
  signature: Buffer,
): boolean {
  try {
    return (
      isCanonicalP256Spki(publicKey) &&
      grant.signerKeyId === evidenceKeyId(publicKey) &&
      verifyConsumerCose(coseContext, publicKey, encodePlatformSuperAdminGrant(grant), signature)
    );
  } catch {
    return false;
  }
}

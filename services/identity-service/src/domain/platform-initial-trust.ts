import { createHash } from 'node:crypto';
import { z } from 'zod';
import definition from '../../../../schemas/canonical/platform-initial-trust-v3.json' with { type: 'json' };
import schemaRegistry from '../../../../schemas/json/schema-identity-registry.json' with { type: 'json' };

import {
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
  platformAdministrationModel,
} from './platform-provisioning-scope.js';

// Local installation authority is a distinct purpose, never an ordinary approval
// or a C17-defined production envelope. Its key is pinned by the installation.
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
  throw new Error('Platform initial trust schema registration mismatch');
const coseContext = {
  contentType: 'application/pc+cbor',
  schemaId: definition.schemaId,
  schemaVersion: Number(definition.schemaVersion.split('.')[0]),
  purposeCode: definition.purposeCode,
  signatureProfileVersion: 2,
  externalAadHex: Buffer.from(definition.purpose, 'utf8').toString('hex'),
};
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const operator = z.strictObject({
  principalId: z.uuidv7(),
  displayName: z.string().trim().min(1).max(160),
  subject: z.string().min(1).max(255),
});
export const initialPlatformTrustSchema = z
  .strictObject({
    installationId: z.uuidv7(),
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    platformContextId: z.uuidv7(),
    issuer: z.url(),
    audience: z.string().min(1).max(256),
    origin: z.url(),
    operators: z.tuple([operator, operator]),
    actionIntentIds: z
      .array(z.string().regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u))
      .min(1)
      .max(256),
    issuedAtMs: z.number().int().nonnegative().safe(),
    expiresAtMs: z.number().int().positive().safe(),
    signerKeyId: digest,
    resourceScope: z.literal(platformProvisioningResourceScope),
    controlPolicySignerKeyId: digest,
    authorityClass: z.literal(platformSuperAdminAuthority),
    platformGrantSignerKeyId: digest,
    platformAuthorityModel: z.literal(platformAdministrationModel),
  })
  .superRefine((value, context) => {
    const [first, second] = value.operators;
    const actions = value.actionIntentIds;
    if (
      first.principalId === second.principalId ||
      first.subject === second.subject ||
      value.expiresAtMs <= value.issuedAtMs ||
      value.expiresAtMs - value.issuedAtMs > 604_800_000 ||
      actions.some((action, index) => index > 0 && action <= actions[index - 1]!) ||
      new URL(value.origin).origin !== value.origin
    )
      context.addIssue({ code: 'custom', message: 'Invalid initial Platform trust' });
  });
export type InitialPlatformTrust = z.infer<typeof initialPlatformTrustSchema>;

const uuidBytes = (value: string) => Buffer.from(value.replaceAll('-', ''), 'hex');
const digestBytes = (value: string) => Buffer.from(value.slice(7), 'hex');

/** Only canonical bytes and the separately pinned key establish installation provenance. */
export function encodeInitialPlatformTrust(input: InitialPlatformTrust): Buffer {
  const value = initialPlatformTrustSchema.parse(input);
  return encodeCbor(
    new Map<number, CborValue>([
      [1, definition.purpose],
      [2, definition.schemaId],
      [3, definition.schemaVersion],
      [4, definitionDigest],
      [5, uuidBytes(value.installationId)],
      [6, uuidBytes(value.participantId)],
      [7, uuidBytes(value.privacyDomainId)],
      [8, uuidBytes(value.platformContextId)],
      [9, value.issuer],
      [10, value.audience],
      [11, value.origin],
      [
        12,
        value.operators.map((item) => [
          uuidBytes(item.principalId),
          item.displayName,
          item.subject,
        ]),
      ],
      [13, value.actionIntentIds],
      [14, value.issuedAtMs],
      [15, value.expiresAtMs],
      [16, digestBytes(value.signerKeyId)],
      [17, value.resourceScope],
      [18, digestBytes(value.controlPolicySignerKeyId)],
      [19, value.authorityClass],
      [20, digestBytes(value.platformGrantSignerKeyId)],
      [21, value.platformAuthorityModel],
    ]),
  );
}

export function signInitialPlatformTrust(
  value: InitialPlatformTrust,
  privateKey: Buffer,
  publicKey: Buffer,
) {
  if (!isCanonicalP256Spki(publicKey) || value.signerKeyId !== evidenceKeyId(publicKey))
    throw new Error('Initial trust key mismatch');
  const payload = encodeInitialPlatformTrust(value);
  return { payload, cose: signConsumerCose(coseContext, privateKey, publicKey, payload) };
}

export function verifyInitialPlatformTrust(
  value: InitialPlatformTrust,
  publicKey: Buffer,
  cose: Buffer,
): boolean {
  try {
    return (
      isCanonicalP256Spki(publicKey) &&
      value.signerKeyId === evidenceKeyId(publicKey) &&
      verifyConsumerCose(coseContext, publicKey, encodeInitialPlatformTrust(value), cose)
    );
  } catch {
    return false;
  }
}

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import definition from '../../../../schemas/canonical/participant-provisioning-policy-v3.json' with { type: 'json' };
import schemaRegistry from '../../../../schemas/json/schema-identity-registry.json' with { type: 'json' };
import {
  participantAdministrationModel,
  participantSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';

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
import { encodeInitialPlatformTrust, type InitialPlatformTrust } from './platform-initial-trust.js';
import { isCanonicalP256Spki } from './local-p256-key.js';

/** Participant administration only; no Platform appointment or runtime data access. */
export const initialParticipantAdministrationActions = [
  'ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1',
  'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1',
  'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1',
  'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1',
  'ACT-IDENTITY_CREATE_SESSION-V1',
  'ACT-IDENTITY_DELETE_SESSION-V1',
  'ACT-IDENTITY_UPDATE_STEP_UP-V1',
  'ACT-PARTICIPANTS_READ_COLLECTION-V1',
  'ACT-PARTICIPANTS_READ_RESOURCE-V1',
  'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1',
  'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1',
  'ACT-PARTICIPANT_CREATE_MEMBER-V1',
  'ACT-POLICY_APPROVE_REQUEST-V1',
  'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1',
] as const;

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
  throw new Error('Participant provisioning policy schema registration mismatch');
const coseContext = {
  contentType: 'application/pc+cbor',
  schemaId: definition.schemaId,
  schemaVersion: Number(definition.schemaVersion.split('.')[0]),
  purposeCode: definition.purposeCode,
  signatureProfileVersion: 2,
  externalAadHex: Buffer.from(definition.purpose, 'utf8').toString('hex'),
};
const digestSchema = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const initialAuthorityLifetimeMs = 365 * 24 * 60 * 60 * 1000;
export const participantProvisioningPolicyFile = 'platform_provisioning_policy_v3';
export const platformProvisioningPolicySchema = z
  .strictObject({
    installationId: z.uuidv7(),
    installationDigest: digestSchema,
    platformContextId: z.uuidv7(),
    actionIntentIds: z
      .array(z.string().regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u))
      .min(1)
      .max(256),
    targetRule: z.literal('approved-participant-root-only'),
    authorityValidUntilMs: z.number().int().positive().safe(),
    signerKeyId: digestSchema,
    administratorClass: z.literal(participantSuperAdminAuthority),
    administrationModel: z.literal(participantAdministrationModel),
  })
  .superRefine((value, context) => {
    if (
      value.actionIntentIds.some(
        (action, index) => index > 0 && action <= value.actionIntentIds[index - 1]!,
      )
    )
      context.addIssue({ code: 'custom', message: 'Invalid provisioning policy actions' });
  });
export type PlatformProvisioningPolicy = z.infer<typeof platformProvisioningPolicySchema>;

const digest = (value: Buffer) => `sha256:${createHash('sha256').update(value).digest('hex')}`;
const uuidBytes = (value: string) => Buffer.from(value.replaceAll('-', ''), 'hex');
const digestBytes = (value: string) => Buffer.from(value.slice(7), 'hex');

export function initialProvisioningPolicy(
  trust: InitialPlatformTrust,
  publicKey: Buffer,
): PlatformProvisioningPolicy {
  return platformProvisioningPolicySchema.parse({
    installationId: trust.installationId,
    installationDigest: digest(encodeInitialPlatformTrust(trust)),
    platformContextId: trust.platformContextId,
    actionIntentIds: [...initialParticipantAdministrationActions],
    targetRule: 'approved-participant-root-only',
    authorityValidUntilMs: trust.issuedAtMs + initialAuthorityLifetimeMs,
    signerKeyId: evidenceKeyId(publicKey),
    administratorClass: participantSuperAdminAuthority,
    administrationModel: participantAdministrationModel,
  });
}

export function encodeProvisioningPolicy(input: PlatformProvisioningPolicy): Buffer {
  const value = platformProvisioningPolicySchema.parse(input);
  return encodeCbor(
    new Map<number, CborValue>([
      [1, definition.purpose],
      [2, definition.schemaId],
      [3, definition.schemaVersion],
      [4, definitionDigest],
      [5, uuidBytes(value.installationId)],
      [6, digestBytes(value.installationDigest)],
      [7, uuidBytes(value.platformContextId)],
      [8, value.actionIntentIds],
      [9, value.targetRule],
      [10, value.authorityValidUntilMs],
      [11, digestBytes(value.signerKeyId)],
      [12, value.administratorClass],
      [13, value.administrationModel],
    ]),
  );
}

export function signProvisioningPolicy(
  value: PlatformProvisioningPolicy,
  privateKey: Buffer,
  publicKey: Buffer,
): Buffer {
  if (!isCanonicalP256Spki(publicKey) || value.signerKeyId !== evidenceKeyId(publicKey))
    throw new Error('Provisioning policy key mismatch');
  return signConsumerCose(coseContext, privateKey, publicKey, encodeProvisioningPolicy(value));
}

export function verifyProvisioningPolicy(
  value: PlatformProvisioningPolicy,
  publicKey: Buffer,
  cose: Buffer,
): boolean {
  try {
    return (
      isCanonicalP256Spki(publicKey) &&
      value.signerKeyId === evidenceKeyId(publicKey) &&
      verifyConsumerCose(coseContext, publicKey, encodeProvisioningPolicy(value), cose)
    );
  } catch {
    return false;
  }
}

/** Read the separately pinned policy only for the exact signed installation. */
export async function readInitialProvisioningPolicy(
  trustKeyFile: string,
  trust: InitialPlatformTrust,
): Promise<{ policy: PlatformProvisioningPolicy; digest: string } | undefined> {
  try {
    const directory = dirname(trustKeyFile);
    const publicKey = await readFile(join(directory, 'platform_provisioning_public_key'));
    const retained = z
      .strictObject({
        policy: platformProvisioningPolicySchema,
        signature: z.string().regex(/^[A-Za-z0-9_-]+$/u),
      })
      .parse(
        JSON.parse(await readFile(join(directory, participantProvisioningPolicyFile), 'utf8')),
      );
    const signature = Buffer.from(retained.signature, 'base64url');
    if (
      signature.toString('base64url') !== retained.signature ||
      retained.policy.authorityValidUntilMs <= Date.now() ||
      retained.policy.installationId !== trust.installationId ||
      retained.policy.installationDigest !== digest(encodeInitialPlatformTrust(trust)) ||
      retained.policy.platformContextId !== trust.platformContextId ||
      retained.policy.authorityValidUntilMs !== trust.issuedAtMs + initialAuthorityLifetimeMs ||
      !verifyProvisioningPolicy(retained.policy, publicKey, signature)
    )
      return undefined;
    return { policy: retained.policy, digest: digest(encodeProvisioningPolicy(retained.policy)) };
  } catch {
    return undefined;
  }
}

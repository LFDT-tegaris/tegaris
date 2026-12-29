import { createHash } from 'node:crypto';
import registry from '../../../../schemas/json/schema-identity-registry.json' with { type: 'json' };
import { canonicalDefinitionJson } from '../../../../packages/security-kernel/src/business-transition/definition.js';

/** Resolve the exact registered identity of a signed document. */
export function signedDefinitionRegistration(definition: {
  readonly schemaId: number;
  readonly schemaVersion: string;
  readonly purposeCode: number;
  readonly purpose: string;
  readonly typeName: string;
  readonly ownerLane: string;
  readonly version: number;
}) {
  const digest = createHash('sha256').update(canonicalDefinitionJson(definition)).digest();
  const registrations = registry.entries.filter((entry) => entry.schemaId === definition.schemaId);
  const registration = registrations[0];
  if (
    registrations.length !== 1 ||
    !registration ||
    registration.schemaVersion !== definition.schemaVersion ||
    registration.purpose !== definition.purpose ||
    registration.typeName !== definition.typeName ||
    registration.ownerLane !== definition.ownerLane ||
    !('purposeCode' in registration) ||
    registration.purposeCode !== definition.purposeCode ||
    !('schemaDigest' in registration) ||
    registration.schemaDigest !== `sha256:${digest.toString('hex')}` ||
    registry.entries.some(
      (entry) =>
        'purposeCode' in entry &&
        entry.purposeCode === definition.purposeCode &&
        entry.schemaId !== definition.schemaId,
    )
  )
    throw new Error('Signed document schema registration mismatch');
  return {
    digest,
    context: {
      contentType: 'application/pc+cbor',
      schemaId: definition.schemaId,
      schemaVersion: definition.version,
      purposeCode: definition.purposeCode,
      signatureProfileVersion: 2,
      externalAadHex: Buffer.from(definition.purpose, 'utf8').toString('hex'),
    },
  };
}

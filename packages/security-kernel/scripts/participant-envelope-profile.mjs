import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { format, resolveConfig } from 'prettier';
import {
  canonicalDefinitionJson,
  definitionDigest,
} from '../src/business-transition/definition.ts';

const projection = 'schemas/canonical/participant-authority-envelope-v1.json';
const signingProjection =
  'schemas/canonical/identity-envelope-signing-profiles/participant-authority-envelope-v1.json';

/** Separate adoption preserves the existing Platform/delegation signature profile. */
export async function registerParticipantEnvelopeProfile(registry, root, emit) {
  const definition = JSON.parse(await readFile(new URL(projection, root), 'utf8'));
  if (
    definition.name !== 'pc.identity.participant-authority-envelope' ||
    definition.typeName !== 'ParticipantAuthorityEnvelopeV1' ||
    definition.schemaId !== 24040 ||
    definition.schemaVersion !== 1 ||
    definition.purpose?.name !== 'pc.cose.participant-authority-envelope.v1' ||
    definition.purpose?.code !== 377 ||
    canonicalDefinitionJson(definition.scalarTypes.issuance) !==
      canonicalDefinitionJson({ PARTICIPANT_ROOT: 4 })
  )
    throw new Error('Participant envelope allocation mismatch');
  const digest = `sha256:${definitionDigest(definition).toString('hex')}`;
  const entry = {
    ownerLane: definition.ownerLane,
    projectionRefs: [projection],
    purpose: definition.purpose.name,
    purposeCode: definition.purpose.code,
    schemaDigest: digest,
    schemaId: definition.schemaId,
    schemaVersion: definition.semanticVersion,
    signatureContextRule:
      'PC_COSE_SIGN1_PROFILE_2_ES256_EXACT_TYPED_ENVELOPE_DEFINITION_AAD_AND_ADMITTED_IDENTITY_KEY',
    signed: true,
    typeName: definition.typeName,
  };
  const matches = registry.entries.filter(
    (item) =>
      item.schemaId === entry.schemaId ||
      item.purpose === entry.purpose ||
      item.purposeCode === entry.purposeCode ||
      item.typeName === entry.typeName ||
      item.projectionRefs?.includes(projection),
  );
  if (
    matches.length > 1 ||
    matches.some((item) => canonicalDefinitionJson(item) !== canonicalDefinitionJson(entry))
  )
    throw new Error('Participant envelope allocation collision or definition drift');
  if (matches.length === 0) registry.entries.push(entry);
  const context = {
    schemaId: definition.schemaId,
    schemaVersion: definition.schemaVersion,
    purpose: entry.purpose,
    purposeCode: entry.purposeCode,
    definitionDigest: digest,
    contentType: definition.cose.contentType,
    externalAadHex: definition.cose.externalAadHex,
    signatureProfileVersion: definition.cose.signatureProfileVersion,
    types: definition.types,
  };
  const profile = {
    profileId: 'pc.identity.participant-authority-envelope.v1',
    profileVersion: 1,
    schemaId: context.schemaId,
    schemaVersion: context.schemaVersion,
    schemaDefinitionDigest: digest,
    purpose: context.purpose,
    purposeCode: context.purposeCode,
    actionIntentId: 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1',
    catalogOperationId: 'ID-OP-ENVELOPE-ACTIVATE',
    aggregateType: 'authority-envelope',
  };
  await emit(new URL(signingProjection, root), `${JSON.stringify(profile, null, 2)}\n`);
  const path = new URL('../src/identity-envelope/participant-generated.ts', import.meta.url);
  const source = `// Generated from ${projection}. Do not edit.\nexport const participantEnvelopeContext = ${JSON.stringify(context)} as const;\nexport const participantEnvelopeSigningProfile = Object.freeze(${JSON.stringify(profile)} as const);\nexport const participantEnvelopeSigningProfileJson = ${JSON.stringify(canonicalDefinitionJson(profile))};\nexport const participantEnvelopeSigningProfileDigest = ${JSON.stringify(`sha256:${definitionDigest(profile).toString('hex')}`)};\n`;
  await emit(
    path,
    await format(source, {
      ...(await resolveConfig(fileURLToPath(path))),
      parser: 'typescript',
    }),
  );
  await emit(
    new URL('crates/pc-policy-core/src/identity_envelope/participant_generated.rs', root),
    `// Generated from ${projection}. Do not edit.\npub const DEFINITION_DIGEST: &str =\n    "${digest}";\npub const SCHEMA_ID: u64 = ${context.schemaId};\npub const PURPOSE_CODE: u64 = ${context.purposeCode};\n`,
  );
}

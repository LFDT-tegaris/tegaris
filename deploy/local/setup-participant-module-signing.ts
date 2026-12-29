import { createHash } from 'node:crypto';
import { existsSync, readFileSync, rmSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { Pool } from 'pg';
import { z } from 'zod';
import { businessTransitionProfiles } from '../../packages/security-kernel/src/business-transition/profiles.generated.js';
import {
  businessSigningTrustDigest,
  businessSigningTrustPreimage,
  type BusinessSigningTrust,
} from '../../packages/security-kernel/src/business-transition/signing-trust.js';
import {
  moduleLifecycleOperations,
  moduleRegistrationOperation,
} from '../../packages/security-kernel/src/module-mutation-operations.js';
import {
  prepareParticipantModuleSigning,
  publishParticipantModuleSigning,
} from './participant-module-signing-material.js';

const root = '/data';
const participantId = z.uuidv7().parse(process.argv[2]);
const privacyDomainId = z.uuidv7().parse(process.argv[3]);
const projections = [
  join(root, 'config/participant-module-signing.json'),
  join(root, 'credentials/control-api/participant_module_client_cert'),
  join(root, 'credentials/control-api/participant_module_client_key'),
];
if (projections.some(existsSync))
  throw new Error('Participant module signing is already configured; retain and inspect it');
const operations = [
  moduleRegistrationOperation,
  ...moduleLifecycleOperations.filter((operation) => operation.operationClass !== 'UPDATE'),
];
const profiles = businessTransitionProfiles.filter((profile) =>
  operations.some(
    (operation) =>
      operation.catalogOperationId === profile.catalogOperationId &&
      operation.actionIntentId === profile.actionIntentId,
  ),
);
if (profiles.length !== operations.length) throw new Error('Missing module receipt profiles');
const pool = new Pool({
  host: 'control-pg',
  port: 5432,
  database: 'openpc_control',
  user: 'openpc_control',
  password: readFileSync(join(root, 'secrets/control_pg_password'), 'utf8').trim(),
  max: 1,
});
const client = await pool.connect();
let material: ReturnType<typeof prepareParticipantModuleSigning> | undefined;
try {
  await client.query('begin');
  const scope = await client.query(
    `select 1 from control.participant p
    join control.privacy_domain d on d.participant_id=p.participant_id and d.privacy_domain_id=$2 and d.state='ACTIVE'
    join control.participant_bootstrap_custody c on c.participant_id=p.participant_id and c.state='ACCEPTED'
    where p.participant_id=$1 and p.state='ACTIVE'
      and (select count(*) from control.participant_bootstrap_invitee i where i.participant_id=p.participant_id
        and i.mandate_id=c.mandate_id and i.state='ACTIVE')=2 for update of p`,
    [participantId, privacyDomainId],
  );
  if (scope.rowCount !== 1)
    throw new Error('An active Participant with both initial administrators is required');
  const existing = await client.query(
    `select 1 from control.business_signing_selection
    where participant_id=$1 and privacy_domain_id=$2 and environment_id='local' and profile_digest=any($3::bytea[])`,
    [
      participantId,
      privacyDomainId,
      profiles.map((profile) => Buffer.from(profile.profileDigest.slice(7), 'hex')),
    ],
  );
  if (existing.rowCount) throw new Error('Module receipt signing already has an owner');
  material = prepareParticipantModuleSigning(root, participantId, privacyDomainId);
  const { descriptor, certificate, publicKey, credentialId, workloadId, principalId } = material;
  for (const profile of profiles) {
    await client.query(
      `insert into control.business_transition_profile(profile_id,profile_version,profile_digest,schema_definition_digest,
      definition_canonical_json,action_intent_id,catalog_operation_id,resource_type,aggregate_type,sequence_namespace,transition_kind)
      values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) on conflict do nothing`,
      [
        profile.profileId,
        profile.profileVersion,
        Buffer.from(profile.profileDigest.slice(7), 'hex'),
        Buffer.from(profile.schemaDefinitionDigest.slice(7), 'hex'),
        Buffer.from(profile.definitionCanonicalJson),
        profile.actionIntentId,
        profile.catalogOperationId,
        profile.resourceType,
        profile.aggregateType,
        profile.sequenceNamespace,
        profile.transitionKind,
      ],
    );
    const exact = await client.query(
      `select 1 from control.business_transition_profile where profile_id=$1 and profile_version=$2
      and profile_digest=$3 and schema_definition_digest=$4 and definition_canonical_json=$5 and action_intent_id=$6
      and catalog_operation_id=$7 and resource_type=$8 and aggregate_type=$9 and sequence_namespace=$10 and transition_kind=$11`,
      [
        profile.profileId,
        profile.profileVersion,
        Buffer.from(profile.profileDigest.slice(7), 'hex'),
        Buffer.from(profile.schemaDefinitionDigest.slice(7), 'hex'),
        Buffer.from(profile.definitionCanonicalJson),
        profile.actionIntentId,
        profile.catalogOperationId,
        profile.resourceType,
        profile.aggregateType,
        profile.sequenceNamespace,
        profile.transitionKind,
      ],
    );
    if (exact.rowCount !== 1)
      throw new Error('Existing receipt profile differs from the registered profile');
  }
  await client.query(
    `insert into control.principal(principal_id,participant_id,kind,display_label,state,authority_epoch)
    values($1,$2,'WORKLOAD','Local module receipt signer','ACTIVE',1)`,
    [principalId, participantId],
  );
  await client.query(
    `insert into control.credential(credential_id,participant_id,principal_id,kind,issuer,subject,audience,
    public_key_digest,state,credential_epoch,valid_from,valid_until,public_key_spki_der,secret_fingerprint)
    values($1,$2,$3,'WORKLOAD_MTLS','urn:openpc:local-signing-provider-ca',$4,$5,$6,'ACTIVE',1,$7,$8,$9,$10)`,
    [
      credentialId,
      participantId,
      principalId,
      `urn:openpc:participant:${participantId}:workload:${workloadId}`,
      `urn:openpc:workload:${workloadId}`,
      material.credentialPublicDigest,
      new Date(certificate.validFrom),
      new Date(certificate.validTo),
      material.transportSpki,
      material.credentialFingerprint,
    ],
  );
  const admissionReference = 'OpenPC local Participant module receipt signing setup';
  const admissionDigest = createHash('sha256')
    .update(admissionReference)
    .update(participantId)
    .update(privacyDomainId)
    .update(publicKey)
    .digest();
  const grants = profiles
    .map((profile) => ({
      profileId: profile.profileId,
      profileVersion: profile.profileVersion,
      profileDigest: Buffer.from(profile.profileDigest.slice(7), 'hex'),
      actionIntentId: profile.actionIntentId,
      catalogOperationId: profile.catalogOperationId,
    }))
    .sort(
      (a, b) =>
        Buffer.compare(Buffer.from(a.profileId), Buffer.from(b.profileId)) ||
        a.profileVersion - b.profileVersion,
    );
  const trust: BusinessSigningTrust = {
    participantId,
    privacyDomainId,
    environmentId: 'local',
    signerId: descriptor.fingerprint,
    publicKeySpkiDer: publicKey,
    workloadCredentialId: credentialId,
    workloadCredentialEpoch: 1n,
    keyEpoch: 1n,
    validFromNs: BigInt(descriptor.validFromNs),
    validUntilNs: BigInt(descriptor.validUntilNs),
    admissionKind: 'BOOTSTRAP',
    admissionReference,
    admissionDigest,
    secretClass: 'SECRET-SIGNING-KEY',
    secretReference: descriptor.reference,
    secretVersion: descriptor.version,
    grants,
  };
  await client.query(
    `insert into control.business_signing_key(participant_id,privacy_domain_id,signer_id,environment_id,public_key_spki_der,
    workload_credential_id,workload_credential_epoch,key_epoch,valid_from_ns,valid_until_ns,admission_kind,admission_reference,admission_digest,
    secret_class,secret_reference,secret_version,trust_preimage,trust_digest) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
    [
      participantId,
      privacyDomainId,
      trust.signerId,
      trust.environmentId,
      publicKey,
      credentialId,
      '1',
      '1',
      descriptor.validFromNs,
      descriptor.validUntilNs,
      trust.admissionKind,
      admissionReference,
      admissionDigest,
      trust.secretClass,
      trust.secretReference,
      trust.secretVersion,
      businessSigningTrustPreimage(trust),
      businessSigningTrustDigest(trust),
    ],
  );
  for (const grant of grants)
    await client.query(
      `insert into control.business_signing_grant(participant_id,privacy_domain_id,signer_id,profile_digest)
    values($1,$2,$3,$4)`,
      [participantId, privacyDomainId, trust.signerId, grant.profileDigest],
    );
  const now = (BigInt(Date.now()) * 1_000_000n).toString();
  await client.query(
    `insert into control.business_signing_key_state(participant_id,privacy_domain_id,signer_id,state,changed_at_ns,change_reference,change_digest)
    values($1,$2,$3,'ADMITTED',$4,$5,$6)`,
    [participantId, privacyDomainId, trust.signerId, now, admissionReference, admissionDigest],
  );
  const activeDigest = createHash('sha256')
    .update('OpenPC local module signer activation')
    .update(admissionDigest)
    .digest();
  await client.query(
    `update control.business_signing_key_state set state='ACTIVE',row_version=row_version+1,change_digest=$4
    where participant_id=$1 and privacy_domain_id=$2 and signer_id=$3`,
    [participantId, privacyDomainId, trust.signerId, activeDigest],
  );
  for (const grant of grants)
    await client.query(
      `insert into control.business_signing_selection(participant_id,privacy_domain_id,environment_id,
    profile_digest,signer_id,changed_at_ns,change_reference,change_digest) values($1,$2,'local',$3,$4,$5,$6,$7)`,
      [
        participantId,
        privacyDomainId,
        grant.profileDigest,
        trust.signerId,
        now,
        admissionReference,
        activeDigest,
      ],
    );
  publishParticipantModuleSigning(root, material);
  await client.query('commit');
  process.stdout.write(
    'Participant module receipt signer configured for register, install and enable.\n',
  );
} catch (error) {
  await client.query('rollback').catch(() => undefined);
  if (material) {
    rmSync(material.directory, { recursive: true, force: true });
    for (const file of projections) if (existsSync(file)) unlinkSync(file);
  }
  throw error;
} finally {
  client.release();
  await pool.end();
}

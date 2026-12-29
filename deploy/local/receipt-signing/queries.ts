import type { PoolClient } from 'pg';
import { createHash } from 'node:crypto';
import type { businessTransitionProfiles } from '../../../packages/security-kernel/src/business-transition/profiles.generated.js';
import {
  businessSigningTrustDigest,
  businessSigningTrustPreimage,
  type BusinessSigningTrust,
} from '../../../packages/security-kernel/src/business-transition/signing-trust.js';

type ReceiptProfile = (typeof businessTransitionProfiles)[number];

export async function ensureReceiptProfile(client: PoolClient, p: ReceiptProfile) {
  const values = [
    p.profileId,
    p.profileVersion,
    Buffer.from(p.profileDigest.slice(7), 'hex'),
    Buffer.from(p.schemaDefinitionDigest.slice(7), 'hex'),
    Buffer.from(p.definitionCanonicalJson),
    p.actionIntentId,
    p.catalogOperationId,
    p.resourceType,
    p.aggregateType,
    p.sequenceNamespace,
    p.transitionKind,
  ];
  await client.query(
    `insert into control.business_transition_profile(profile_id,profile_version,profile_digest,schema_definition_digest,
    definition_canonical_json,action_intent_id,catalog_operation_id,resource_type,aggregate_type,sequence_namespace,transition_kind)
    values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) on conflict do nothing`,
    values,
  );
  const exact = await client.query(
    `select 1 from control.business_transition_profile where profile_id=$1 and profile_version=$2
    and profile_digest=$3 and schema_definition_digest=$4 and definition_canonical_json=$5 and action_intent_id=$6
    and catalog_operation_id=$7 and resource_type=$8 and aggregate_type=$9 and sequence_namespace=$10 and transition_kind=$11`,
    values,
  );
  if (exact.rowCount !== 1) throw new Error('Existing receipt profile differs');
}
export async function readReceiptSelection(
  client: PoolClient,
  participant: string,
  privacy: string,
  profile: ReceiptProfile,
) {
  const result = await client.query<{ signer: string; state: string }>(
    `select s.signer_id as signer,k.state from control.business_signing_selection s
     join control.business_signing_key_state k using(participant_id,privacy_domain_id,signer_id)
     where s.participant_id=$1 and s.privacy_domain_id=$2 and s.environment_id='local' and s.profile_digest=$3 for share of s,k`,
    [participant, privacy, Buffer.from(profile.profileDigest.slice(7), 'hex')],
  );
  if (result.rowCount && (result.rowCount !== 1 || !result.rows[0]))
    throw new Error('Conflicting receipt signer selection');
  return result.rows[0];
}
export async function insertReceiptTrust(
  client: PoolClient,
  trust: BusinessSigningTrust,
  profile: ReceiptProfile,
) {
  await client.query(
    `insert into control.business_signing_key(participant_id,privacy_domain_id,signer_id,environment_id,public_key_spki_der,
    workload_credential_id,workload_credential_epoch,key_epoch,valid_from_ns,valid_until_ns,admission_kind,admission_reference,admission_digest,
    secret_class,secret_reference,secret_version,trust_preimage,trust_digest)
    values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
    [
      trust.participantId,
      trust.privacyDomainId,
      trust.signerId,
      trust.environmentId,
      trust.publicKeySpkiDer,
      trust.workloadCredentialId,
      trust.workloadCredentialEpoch.toString(),
      trust.keyEpoch.toString(),
      trust.validFromNs.toString(),
      trust.validUntilNs.toString(),
      trust.admissionKind,
      trust.admissionReference,
      trust.admissionDigest,
      trust.secretClass,
      trust.secretReference,
      trust.secretVersion,
      businessSigningTrustPreimage(trust),
      businessSigningTrustDigest(trust),
    ],
  );
  await client.query(
    `insert into control.business_signing_grant(participant_id,privacy_domain_id,signer_id,profile_digest) values($1,$2,$3,$4)`,
    [
      trust.participantId,
      trust.privacyDomainId,
      trust.signerId,
      Buffer.from(profile.profileDigest.slice(7), 'hex'),
    ],
  );
  const now = (BigInt(Date.now()) * 1_000_000n).toString();
  const activationDigest = createHash('sha256')
    .update('OpenPC local exact receipt signer activation')
    .update(trust.admissionDigest)
    .digest();
  const values = [
    trust.participantId,
    trust.privacyDomainId,
    trust.signerId,
    now,
    trust.admissionReference,
    trust.admissionDigest,
  ];
  await client.query(
    `insert into control.business_signing_key_state(participant_id,privacy_domain_id,signer_id,state,changed_at_ns,change_reference,change_digest)
    values($1,$2,$3,'ADMITTED',$4,$5,$6)`,
    values,
  );
  await client.query(
    `update control.business_signing_key_state set state='ACTIVE',row_version=row_version+1,change_digest=$4
    where participant_id=$1 and privacy_domain_id=$2 and signer_id=$3 and state='ADMITTED'`,
    [trust.participantId, trust.privacyDomainId, trust.signerId, activationDigest],
  );
  await client.query(
    `insert into control.business_signing_selection(participant_id,privacy_domain_id,environment_id,profile_digest,signer_id,changed_at_ns,change_reference,change_digest)
    values($1,$2,'local',$3,$4,$5,$6,$7)`,
    [
      trust.participantId,
      trust.privacyDomainId,
      Buffer.from(profile.profileDigest.slice(7), 'hex'),
      trust.signerId,
      now,
      trust.admissionReference,
      activationDigest,
    ],
  );
}

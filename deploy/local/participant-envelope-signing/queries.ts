import type { PoolClient } from 'pg';
import { createHash } from 'node:crypto';
import {
  participantEnvelopeContext as context,
  participantEnvelopeSigningProfile as profile,
  participantEnvelopeSigningProfileJson as json,
  participantEnvelopeSigningProfileDigest as profileDigest,
} from '../../../packages/security-kernel/src/identity-envelope/participant-generated.js';
import {
  identityEnvelopeSigningTrustPreimage,
  identityEnvelopeSigningTrustDigest,
  type IdentityEnvelopeSigningTrust,
} from '../../../packages/security-kernel/src/identity-envelope/signing-trust.js';

export async function envelopeSignerScope(
  client: PoolClient,
  participant: string,
  privacy: string,
  credential: string,
) {
  await client.query('select pg_advisory_xact_lock(hashtextextended($1,0))', [
    `participant-envelope-signer:${participant}:${privacy}`,
  ]);
  const r = await client.query<{
    participantEpoch: string;
    principalEpoch: string;
    credentialEpoch: string;
    publicKey: Buffer;
    fingerprint: Buffer;
  }>(
    `select p.authority_epoch::text as "participantEpoch",n.authority_epoch::text as "principalEpoch",
      c.credential_epoch::text as "credentialEpoch",c.public_key_spki_der as "publicKey",c.secret_fingerprint as fingerprint
     from control.credential c join control.principal n using(participant_id,principal_id)
     join control.participant p using(participant_id)
     join control.privacy_domain d on d.participant_id=p.participant_id and d.privacy_domain_id=$2
     where c.participant_id=$1 and c.credential_id=$3 and c.kind='WORKLOAD_MTLS' and c.state='ACTIVE'
       and n.kind='WORKLOAD' and n.state='ACTIVE' and p.state='ACTIVE' and d.state='ACTIVE'
       and c.valid_from<=clock_timestamp() and c.valid_until>clock_timestamp() for share of c,n,p,d nowait`,
    [participant, privacy, credential],
  );
  if (r.rowCount !== 1 || !r.rows[0])
    throw new Error('Participant envelope signing transport is unavailable');
  return r.rows[0];
}
export async function envelopeSignerSelection(
  client: PoolClient,
  participant: string,
  privacy: string,
) {
  const r = await client.query<{ signer: string; digest: Buffer; state: string }>(
    `select s.signer_id as signer,k.trust_digest as digest,l.state from control.identity_envelope_signing_selection s
     join control.business_signing_key k using(participant_id,privacy_domain_id,signer_id)
     join control.business_signing_key_state l using(participant_id,privacy_domain_id,signer_id)
     where s.participant_id=$1 and s.privacy_domain_id=$2 and s.environment_id='local' and s.profile_digest=$3
       and k.signing_purpose_code=$4 and s.admission_version=1 for share of s,k,l`,
    [participant, privacy, Buffer.from(profileDigest.slice(7), 'hex'), context.purposeCode],
  );
  if (r.rowCount && (r.rowCount !== 1 || !r.rows[0]))
    throw new Error('Ambiguous Participant envelope signer');
  return r.rows[0];
}
export async function insertEnvelopeSigningTrust(
  client: PoolClient,
  t: IdentityEnvelopeSigningTrust,
) {
  const digest = Buffer.from(profileDigest.slice(7), 'hex');
  await client.query(
    `insert into control.identity_envelope_signing_profile(profile_id,profile_version,profile_digest,
    schema_definition_digest,definition_canonical_json,signing_purpose_code) values($1,1,$2,$3,$4,$5) on conflict do nothing`,
    [
      profile.profileId,
      digest,
      Buffer.from(context.definitionDigest.slice(7), 'hex'),
      Buffer.from(json),
      context.purposeCode,
    ],
  );
  const exact = await client.query(
    `select 1 from control.identity_envelope_signing_profile where profile_id=$1
    and profile_version=1 and profile_digest=$2 and schema_definition_digest=$3 and definition_canonical_json=$4 and signing_purpose_code=$5`,
    [
      profile.profileId,
      digest,
      Buffer.from(context.definitionDigest.slice(7), 'hex'),
      Buffer.from(json),
      context.purposeCode,
    ],
  );
  if (exact.rowCount !== 1) throw new Error('Participant envelope profile differs');
  await client.query(
    `insert into control.business_signing_key(participant_id,privacy_domain_id,signer_id,environment_id,
    public_key_spki_der,workload_credential_id,workload_credential_epoch,key_epoch,valid_from_ns,valid_until_ns,
    admission_kind,admission_reference,admission_digest,secret_class,secret_reference,secret_version,trust_preimage,trust_digest,
    signing_purpose_code,envelope_workload_participant_epoch,envelope_workload_principal_epoch)
    values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
    [
      t.participantId,
      t.privacyDomainId,
      t.signerId,
      t.environmentId,
      t.publicKeySpkiDer,
      t.workloadCredentialId,
      t.workloadCredentialEpoch.toString(),
      t.keyEpoch.toString(),
      t.validFromNs.toString(),
      t.validUntilNs.toString(),
      t.admissionKind,
      t.admissionReference,
      t.admissionDigest,
      t.secretClass,
      t.secretReference,
      t.secretVersion,
      identityEnvelopeSigningTrustPreimage(t),
      Buffer.from(identityEnvelopeSigningTrustDigest(t).slice(7), 'hex'),
      context.purposeCode,
      t.workloadParticipantEpoch.toString(),
      t.workloadPrincipalEpoch.toString(),
    ],
  );
  await client.query(
    `insert into control.identity_envelope_signing_grant(participant_id,privacy_domain_id,signer_id,signing_purpose_code,profile_digest)
    values($1,$2,$3,$4,$5)`,
    [t.participantId, t.privacyDomainId, t.signerId, context.purposeCode, digest],
  );
  const changed = (BigInt(Date.now()) * 1_000_000n).toString();
  await client.query(
    `insert into control.business_signing_key_state(participant_id,privacy_domain_id,signer_id,state,changed_at_ns,change_reference,change_digest)
    values($1,$2,$3,'ADMITTED',$4,$5,$6)`,
    [
      t.participantId,
      t.privacyDomainId,
      t.signerId,
      changed,
      t.admissionReference,
      t.admissionDigest,
    ],
  );
  await client.query(
    `update control.business_signing_key_state set state='ACTIVE',row_version=row_version+1,change_digest=$4
    where participant_id=$1 and privacy_domain_id=$2 and signer_id=$3 and state='ADMITTED'`,
    [
      t.participantId,
      t.privacyDomainId,
      t.signerId,
      createHash('sha256')
        .update('Participant envelope signer activation')
        .update(t.admissionDigest)
        .digest(),
    ],
  );
  await client.query(
    `insert into control.identity_envelope_signing_selection(participant_id,privacy_domain_id,environment_id,profile_digest,signer_id)
    values($1,$2,'local',$3,$4)`,
    [t.participantId, t.privacyDomainId, digest, t.signerId],
  );
}

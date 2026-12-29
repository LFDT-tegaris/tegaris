import type { PoolClient } from 'pg';
import { IdentityKernelError } from './identity-errors.js';
import type { BootstrapCustodyRow } from './bootstrap-invitation.js';
import type { IdentityRuntimeEvidenceSigner } from './identity-kernel.js';
import { activateInitialAdministratorPair } from './bootstrap-pair-activation.js';

/** Persist one person's verified confirmation without granting Participant authority. */
export async function recordInitialAdministratorConfirmation(
  client: PoolClient,
  input: {
    custody: BootstrapCustodyRow;
    invitationId: string;
    operationId: string;
    credentialId: string;
    credentialEpoch: string;
    credentialPublicKeyDigest: Buffer;
    challengeId: string;
    intentDigest: string;
    challenge: string;
    assertion: string;
    signCount: string;
    proofDigest: string;
    origin: string;
    signer: IdentityRuntimeEvidenceSigner;
  },
) {
  const { custody } = input;
  const other = await client.query<{ state: string; public_key_digest: Buffer | null }>(
    `select invitee.state,credential.public_key_digest from control.participant_bootstrap_invitee invitee
     left join control.credential credential on credential.participant_id=invitee.participant_id and credential.credential_id=invitee.credential_id
     where invitee.participant_id=$1 and invitee.mandate_id=$2 and invitee.invitation_id<>$3 and invitee.state<>'CANCELLED'
     for update of invitee`,
    [custody.participant_id, custody.mandate_id, input.invitationId],
  );
  if (
    other.rowCount !== 1 ||
    other.rows[0]!.public_key_digest?.equals(input.credentialPublicKeyDigest)
  )
    throw new IdentityKernelError('PC-AUTH-0002');
  const challenge = await client.query(
    `update control.mfa_challenge set consumed_at=clock_timestamp(),used_at=clock_timestamp(),used_operation_id=$3,
      signer_credential_id=$4,signer_credential_epoch=$5,row_version=row_version+1
     where participant_id=$1 and mfa_challenge_id=$2 and used_at is null and consumed_at is null`,
    [
      custody.participant_id,
      input.challengeId,
      input.operationId,
      input.credentialId,
      input.credentialEpoch,
    ],
  );
  const credential = await client.query(
    `update control.credential set authenticator_sign_count=$3,row_version=row_version+1
     where participant_id=$1 and credential_id=$2 and state='ACTIVE'`,
    [custody.participant_id, input.credentialId, input.signCount],
  );
  const invitee = await client.query(
    `update control.participant_bootstrap_invitee set state='READY',credential_id=$4,challenge_id=$5,
      intent_digest=$6,challenge=$7,assertion=$8,confirmed_at=clock_timestamp(),row_version=row_version+1
     where participant_id=$1 and mandate_id=$2 and invitation_id=$3 and state='CLAIM_PENDING'`,
    [
      custody.participant_id,
      custody.mandate_id,
      input.invitationId,
      input.credentialId,
      input.challengeId,
      Buffer.from(input.intentDigest.slice(7), 'hex'),
      input.challenge,
      input.assertion,
    ],
  );
  if (challenge.rowCount !== 1 || credential.rowCount !== 1 || invitee.rowCount !== 1)
    throw new IdentityKernelError('PC-AUTH-0002');
  if (other.rows[0]!.state === 'READY')
    return activateInitialAdministratorPair(client, {
      custody,
      invitationId: input.invitationId,
      operationId: input.operationId,
      origin: input.origin,
      signer: input.signer,
      finalProofDigest: input.proofDigest,
      finalCredentialPublicKeyDigest: input.credentialPublicKeyDigest,
    });
  return {
    state: 'READY' as const,
    participantId: custody.participant_id,
    invitationId: input.invitationId,
    mandateId: custody.mandate_id,
  };
}

import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import {
  foundationConfirmationAction,
  foundationConfirmationLifetimeMs,
  foundationOperatorCount,
} from '../../../../packages/security-kernel/src/foundation-policy-contract.js';

import { IdentityKernelError } from './identity-errors.js';
import { verifyLocalWebAuthnAssertion } from './local-webauthn-trust-adapter.js';
import type { InitialPlatformConfig } from './platform-initial-store.js';
import type { StoredFoundationPolicy } from './foundation-policy-store.js';

const hash = (value: string) => createHash('sha256').update(value).digest();
const denied = () => new IdentityKernelError('PC-AUTH-0002');
function reject(stage: string): never {
  process.stderr.write(
    `${JSON.stringify({ boundary: 'foundation_policy_activation', stage, disposition: 'DENIED' })}\n`,
  );
  throw denied();
}

/** Revalidate both distinct assertions and activate under the locked policy row. */
export async function activateConfirmedFoundationPolicy(
  client: PoolClient,
  config: InitialPlatformConfig,
  policy: StoredFoundationPolicy,
): Promise<boolean> {
  await client.query('set local role openpc_platform_initial_runtime');
  let confirmations;
  try {
    confirmations = await client.query<{
      principal_id: string;
      credential_id: string;
      credential_epoch: string;
      session_id: string;
      challenge: string;
      assertion: string;
      created_at: Date;
    }>(
      `select distinct on (confirmation.principal_id) confirmation.principal_id,confirmation.credential_id,
       challenge.signer_credential_epoch::text credential_epoch,challenge.session_id,
       confirmation.challenge,confirmation.assertion,confirmation.created_at
       from control.foundation_policy_confirmation confirmation
       join control.mfa_challenge challenge on challenge.participant_id=confirmation.participant_id
        and challenge.mfa_challenge_id=confirmation.challenge_id and challenge.principal_id=confirmation.principal_id
        and challenge.signer_credential_id=confirmation.credential_id and challenge.consumed_at is not null
        and challenge.consumed_at<=challenge.expires_at and challenge.resource_digest=confirmation.intent_digest
       where confirmation.policy_id=$1 and confirmation.participant_id=$2 and confirmation.intent_digest=$3
       order by confirmation.principal_id,confirmation.created_at desc,confirmation.confirmation_id desc`,
      [policy.policyId, config.participantId, policy.digest],
    );
  } finally {
    await client.query('reset role');
  }
  if (confirmations.rowCount !== foundationOperatorCount) return false;
  if (new Set(confirmations.rows.map((row) => row.credential_id)).size !== foundationOperatorCount)
    reject('distinct_credentials');
  const rpIdHash = `sha256:${hash(new URL(config.origin).hostname).toString('hex')}`;
  const publicKeys = new Set<string>();
  for (const confirmation of confirmations.rows) {
    if (confirmation.created_at.getTime() <= Date.now() - foundationConfirmationLifetimeMs)
      return false;
    const selected = await client.query<{
      subject: string;
      public_key_digest: Buffer;
      public_key_spki_der: Buffer;
      authenticator_sign_count: string;
    }>(
      `select credential.subject,credential.public_key_digest,credential.public_key_spki_der,
       credential.authenticator_sign_count::text from control.credential credential
       join control.principal principal on principal.participant_id=credential.participant_id
        and principal.principal_id=credential.principal_id and principal.state='ACTIVE' and principal.kind='PLATFORM_OPERATOR'
       where credential.participant_id=$1 and credential.principal_id=$2 and credential.credential_id=$3
        and credential.credential_epoch=$4 and credential.kind='WEBAUTHN' and credential.state='ACTIVE'
        and credential.valid_from<=clock_timestamp() and (credential.valid_until is null or credential.valid_until>clock_timestamp()) for share of credential`,
      [
        config.participantId,
        confirmation.principal_id,
        confirmation.credential_id,
        confirmation.credential_epoch,
      ],
    );
    if (selected.rowCount !== 1) reject('current_credential');
    const credential = selected.rows[0]!;
    const proof = verifyLocalWebAuthnAssertion(
      {
        credentialId: confirmation.credential_id,
        externalCredentialId: credential.subject,
        publicKeyDigest: credential.public_key_digest,
        publicKeySpkiDer: credential.public_key_spki_der,
      },
      {
        principalId: confirmation.principal_id,
        sessionId: confirmation.session_id,
        actionIntentId: foundationConfirmationAction,
        resourceDigest: `sha256:${policy.digest.toString('hex')}`,
        challenge: confirmation.challenge,
        rpIdHash,
        allowedOrigin: config.origin,
        assertion: confirmation.assertion,
      },
    );
    if (!proof || BigInt(proof.signCount) > BigInt(credential.authenticator_sign_count))
      reject('confirmation_proof');
    publicKeys.add(credential.public_key_digest.toString('hex'));
  }
  if (publicKeys.size !== foundationOperatorCount) reject('distinct_public_keys');
  await client.query('set local role openpc_platform_initial_runtime');
  try {
    const changed = await client.query(
      `update control.foundation_policy set state='ACTIVE',activated_at=clock_timestamp()
       where policy_id=$1 and participant_id=$2 and state='PENDING'`,
      [policy.policyId, config.participantId],
    );
    if (changed.rowCount !== 1) reject('policy_transition');
  } finally {
    await client.query('reset role');
  }
  return true;
}

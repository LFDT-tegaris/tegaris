import type { PoolClient } from 'pg';
import type {
  WalletRpcChallenge,
  WalletRpcLeaseClaims,
} from '../../../../../packages/security-kernel/src/wallet-rpc.js';

export async function insertWalletRpcChallenge(
  client: PoolClient,
  input: {
    challenge: WalletRpcChallenge;
    message: string;
    operationId: string;
    durationPolicyDigest: Buffer | null;
  },
) {
  const c = input.challenge;
  await client.query(
    `insert into control.wallet_rpc_challenge(challenge_id,participant_id,privacy_domain_id,principal_id,wallet_binding_id,target_runtime_id,
 challenge_document,message,nonce,wallet_epoch,issued_at_ms,expires_at_ms,operation_id,duration_policy_digest)
 values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
    [
      c.challengeId,
      c.participantId,
      c.privacyDomainId,
      c.principalId,
      c.walletBindingId,
      c.targetRuntimeId,
      c,
      input.message,
      Buffer.from(c.nonce, 'hex'),
      c.walletEpoch,
      c.issuedAtMs,
      c.expiresAtMs,
      input.operationId,
      input.durationPolicyDigest,
    ],
  );
}
export async function consumeWalletRpcChallenge(
  client: PoolClient,
  input: { participantId: string; privacyDomainId: string; challengeId: string; leaseId: string },
) {
  const result = await client.query(
    `update control.wallet_rpc_challenge set consumed_at=clock_timestamp(),consumed_lease_id=$4
 where participant_id=$1 and privacy_domain_id=$2 and challenge_id=$3 and consumed_at is null
 and expires_at_ms>floor(extract(epoch from clock_timestamp())*1000)`,
    [input.participantId, input.privacyDomainId, input.challengeId, input.leaseId],
  );
  if (result.rowCount !== 1) throw new Error('Wallet challenge already used or expired');
}
export async function insertWalletRpcLease(
  client: PoolClient,
  input: {
    claims: WalletRpcLeaseClaims;
    challengeId: string;
    tokenDigest: Buffer;
    sourceDigest: Buffer;
    sourceValidUntilNs: string;
    signature: Buffer;
    operationId: string;
    durationPolicyDigest: Buffer | null;
  },
) {
  const c = input.claims;
  await client.query(
    `insert into control.wallet_rpc_lease(lease_id,participant_id,privacy_domain_id,principal_id,wallet_binding_id,target_runtime_id,
 challenge_id,identity_subject_id,principal_epoch,participant_epoch,wallet_epoch,chain_id,wallet_address,audience,token_digest,claims_document,
 source_digest,source_valid_until_ns,wallet_signature,issued_at_ms,expires_at_ms,state,lease_epoch,operation_id,duration_policy_digest)
 values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,'ACTIVE',1,$22,$23)`,
    [
      c.jti,
      c.participantId,
      c.privacyDomainId,
      c.principalId,
      c.walletBindingId,
      c.targetRuntimeId,
      input.challengeId,
      c.sub,
      c.principalEpoch,
      c.participantEpoch,
      c.walletEpoch,
      c.chainId,
      c.walletAddress,
      c.aud,
      input.tokenDigest,
      c,
      input.sourceDigest,
      input.sourceValidUntilNs,
      input.signature,
      c.iat * 1000,
      c.exp * 1000,
      input.operationId,
      input.durationPolicyDigest,
    ],
  );
}

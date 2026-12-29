import type { PoolClient } from 'pg';
import type { WalletRpcChallenge } from '../../../../../packages/security-kernel/src/wallet-rpc.js';

export interface WalletRpcScope {
  participantId: string;
  privacyDomainId: string;
  targetRuntimeId: string;
}
export async function readWalletRpcSource(
  client: PoolClient,
  input: WalletRpcScope & { walletBindingId: string },
) {
  const result = await client.query<{
    principalId: string;
    identitySubjectId: string;
    principalEpoch: string;
    participantEpoch: string;
    walletEpoch: string;
    chainId: string;
    walletAddress: string;
    nowMs: string;
  }>(
    `
  select principal.principal_id::text as "principalId",member.identity_subject_id::text as "identitySubjectId",
    principal.authority_epoch::text as "principalEpoch",participant.authority_epoch::text as "participantEpoch",
    wallet.binding_epoch::text as "walletEpoch",wallet.chain_id::text as "chainId",wallet.wallet_address as "walletAddress",
    floor(extract(epoch from clock_timestamp())*1000)::text as "nowMs"
  from control.wallet_binding wallet join control.principal principal on principal.participant_id=wallet.participant_id and principal.principal_id=wallet.subject_id
  join control.participant_membership member on member.participant_id=principal.participant_id and member.membership_id=principal.principal_id
  join control.participant participant on participant.participant_id=wallet.participant_id
  join control.privacy_domain privacy on privacy.participant_id=wallet.participant_id and privacy.privacy_domain_id=wallet.privacy_domain_id
  join control.runtime_target target on target.participant_id=wallet.participant_id and target.privacy_domain_id=wallet.privacy_domain_id and target.runtime_target_id=$4
  join control.identity_runtime_snapshot_head head on head.participant_id=target.participant_id and head.privacy_domain_id=target.privacy_domain_id and head.target_runtime_id=target.runtime_target_id
  where wallet.participant_id=$1 and wallet.privacy_domain_id=$2 and wallet.wallet_binding_id=$3 and wallet.state='ACTIVE'
   and principal.kind='USER' and principal.state='ACTIVE' and participant.state='ACTIVE' and participant.archived_at is null and privacy.state='ACTIVE'
   -- A failed replacement can need a fresh wallet witness to recover.
   -- Authentication supplies the next snapshot. Runtime still enforces
   -- signed activation and current authority before accepting any request.
   and target.state not in ('OFFLINE','QUARANTINED','INCOMPATIBLE','NACKED')
   and (target.state <> 'FAILED' or target.active_generation_digest is not null)
  limit 2`,
    [input.participantId, input.privacyDomainId, input.walletBindingId, input.targetRuntimeId],
  );
  if (result.rows.length !== 1) throw new Error('Current wallet RPC source unavailable');
  return result.rows[0]!;
}
export async function lockWalletRpcChallenge(
  client: PoolClient,
  input: WalletRpcScope & { challengeId: string },
) {
  const result = await client.query<{
    challengeDocument: WalletRpcChallenge;
    message: string;
    walletBindingId: string;
    consumedLeaseId: string | null;
    issuedAtMs: string;
    expiresAtMs: string;
  }>(
    `
  select challenge_document as "challengeDocument",message,wallet_binding_id::text as "walletBindingId",
   consumed_lease_id::text as "consumedLeaseId",issued_at_ms::text as "issuedAtMs",expires_at_ms::text as "expiresAtMs"
  from control.wallet_rpc_challenge where participant_id=$1 and privacy_domain_id=$2 and target_runtime_id=$3 and challenge_id=$4 for update`,
    [input.participantId, input.privacyDomainId, input.targetRuntimeId, input.challengeId],
  );
  if (result.rows.length !== 1) throw new Error('Wallet challenge unavailable');
  return result.rows[0]!;
}

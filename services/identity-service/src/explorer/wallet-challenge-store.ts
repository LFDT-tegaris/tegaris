import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { localOperationId } from '../domain/local-operation-id.js';
import { explorerFlowDigest, explorerFlowToken } from './flow-custody.js';
import {
  ExplorerWalletChallenge,
  explorerWalletChallengeMessage,
} from './wallet-challenge-message.js';
import {
  lockExplorerWalletBinding,
  scopedOwnerParameters,
  type ScopedExplorerWalletOwner,
} from './wallet-access-store.js';

type WalletSetup = {
  readonly flowDigest: Buffer;
  readonly flowExpiresAt: Date;
  readonly invitationId?: string;
};

type BindingProof = {
  readonly bindingId: string;
  readonly epoch: string;
  readonly address: string;
};

const messageDigest = (message: string) => createHash('sha256').update(message, 'utf8').digest();
const scopedInvitation = `participant_id = $1 and privacy_domain_id = $2 and principal_id = $3
 and identity_subject_id = $4 and chain_id = $5 and invitation_id = $6
 and wallet_binding_id = $7 and binding_epoch = $8 and wallet_address = $9
 and explorer_binding = $10 and expires_at > statement_timestamp()
 and cancelled_at is null and consumed_at is null`;

async function lockActiveInvitation(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  invitationId: string,
  binding: BindingProof,
) {
  const result = await client.query<{ expires_at: Date }>(
    `select expires_at from control.explorer_wallet_invitation
       where ${scopedInvitation} for update`,
    [
      ...scopedOwnerParameters(owner),
      invitationId,
      binding.bindingId,
      binding.epoch,
      binding.address,
      owner.installationBinding,
    ],
  );
  return result.rows[0];
}

/** The caller has verified the scoped human and installation within its
 * transaction. Seal the message using the dedicated Identity custody key.
 */
export async function issueExplorerWalletChallenge(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  setup: WalletSetup,
  input: {
    bindingId: string;
    approvedBrowserOrigin: string;
    sealMessage: (challengeId: string, message: string) => Promise<Buffer>;
  },
) {
  const origin = new URL(input.approvedBrowserOrigin);
  if (origin.protocol !== 'https:' || origin.origin !== input.approvedBrowserOrigin)
    return undefined;
  const current = await lockExplorerWalletBinding(client, owner, input.bindingId);
  if (!current) return undefined;
  const binding = {
    bindingId: input.bindingId,
    epoch: current.binding_epoch,
    address: current.address,
  };
  const invitation = setup.invitationId
    ? await lockActiveInvitation(client, owner, setup.invitationId, binding)
    : undefined;
  if (setup.invitationId && !invitation) return undefined;
  const timestamp = await client.query<{ now: Date }>('select statement_timestamp() as now');
  const issuedAt = timestamp.rows[0]?.now;
  if (!issuedAt) throw new Error('Explorer wallet challenge clock unavailable');
  const expiresAt = new Date(
    Math.min(
      issuedAt.getTime() + ExplorerWalletChallenge.maximumMilliseconds,
      setup.flowExpiresAt.getTime(),
      invitation?.expires_at.getTime() ?? Number.POSITIVE_INFINITY,
    ),
  );
  if (issuedAt >= expiresAt) return undefined;
  const challengeId = localOperationId();
  const nonce = explorerFlowToken();
  const message = explorerWalletChallengeMessage(owner, {
    browserOrigin: origin.origin,
    flowDigest: setup.flowDigest,
    challengeId,
    bindingId: binding.bindingId,
    bindingEpoch: binding.epoch,
    address: binding.address,
    nonce,
    issuedAt,
    expiresAt,
  });
  await client.query(
    `insert into control.explorer_wallet_challenge
       (participant_id, privacy_domain_id, principal_id, identity_subject_id, chain_id,
        challenge_id, flow_digest, wallet_binding_id, binding_epoch, wallet_address,
        explorer_binding, invitation_id, nonce_digest, message_digest, message_sealed, issued_at, expires_at)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
    [
      ...scopedOwnerParameters(owner),
      challengeId,
      setup.flowDigest,
      binding.bindingId,
      binding.epoch,
      binding.address,
      owner.installationBinding,
      setup.invitationId ?? null,
      explorerFlowDigest(nonce),
      messageDigest(message),
      await input.sealMessage(challengeId, message),
      issuedAt,
      expiresAt,
    ],
  );
  return {
    challenge_id: challengeId,
    message,
    signature_type: ExplorerWalletChallenge.signatureType,
    expires_at: Math.floor(expiresAt.getTime() / 1000),
  };
}

const scopedChallenge = `participant_id = $1 and privacy_domain_id = $2 and principal_id = $3
 and identity_subject_id = $4 and chain_id = $5 and challenge_id = $6
 and flow_digest = $7 and explorer_binding = $8 and invitation_id is not distinct from $9::uuid
 and expires_at > statement_timestamp() and consumed_at is null`;

export async function readExplorerWalletChallenge(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  setup: WalletSetup,
  challengeId: string,
) {
  const result = await client.query<{
    wallet_binding_id: string;
    binding_epoch: string;
    wallet_address: string;
    message_digest: Buffer;
    message_sealed: Buffer;
  }>(
    `select wallet_binding_id, binding_epoch::text, wallet_address, message_digest, message_sealed
     from control.explorer_wallet_challenge where ${scopedChallenge}`,
    [
      ...scopedOwnerParameters(owner),
      challengeId,
      setup.flowDigest,
      owner.installationBinding,
      setup.invitationId ?? null,
    ],
  );
  return result.rows[0];
}

/** Only call after the native verifier has matched the signature to the
 * original challenge. No provider or signing call runs while holding locks.
 */
export async function consumeExplorerWalletChallenge(
  client: PoolClient,
  owner: ScopedExplorerWalletOwner,
  setup: WalletSetup,
  input: { challengeId: string; binding: BindingProof; originalMessage: string },
): Promise<boolean> {
  const { binding } = input;
  const current = await lockExplorerWalletBinding(client, owner, binding.bindingId);
  if (!current || current.binding_epoch !== binding.epoch || current.address !== binding.address)
    return false;
  if (
    setup.invitationId &&
    !(await lockActiveInvitation(client, owner, setup.invitationId, binding))
  )
    return false;
  const finished = await client.query(
    `update control.explorer_wallet_challenge set consumed_at = statement_timestamp(), message_sealed = null
     where ${scopedChallenge} and wallet_binding_id = $10 and binding_epoch = $11
       and wallet_address = $12 and message_digest = $13 and $14::timestamptz > statement_timestamp()`,
    [
      ...scopedOwnerParameters(owner),
      input.challengeId,
      setup.flowDigest,
      owner.installationBinding,
      setup.invitationId ?? null,
      binding.bindingId,
      binding.epoch,
      binding.address,
      messageDigest(input.originalMessage),
      setup.flowExpiresAt,
    ],
  );
  if (finished.rowCount !== 1) return false;
  const verification = await client.query(
    `insert into control.explorer_wallet_verification
       (participant_id, privacy_domain_id, principal_id, identity_subject_id, chain_id,
        wallet_binding_id, binding_epoch, wallet_address, challenge_id, verified_at)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,statement_timestamp())
     on conflict (wallet_binding_id, binding_epoch) do nothing`,
    [
      ...scopedOwnerParameters(owner),
      binding.bindingId,
      binding.epoch,
      binding.address,
      input.challengeId,
    ],
  );
  if (verification.rowCount !== 1) return false;
  if (setup.invitationId) {
    const consumed = await client.query(
      `update control.explorer_wallet_invitation set consumed_at = statement_timestamp()
         where ${scopedInvitation}`,
      [
        ...scopedOwnerParameters(owner),
        setup.invitationId,
        binding.bindingId,
        binding.epoch,
        binding.address,
        owner.installationBinding,
      ],
    );
    if (consumed.rowCount !== 1)
      throw new Error('Explorer wallet invitation expired during verification');
  } else {
    await client.query(
      `update control.explorer_wallet_invitation set cancelled_at = statement_timestamp()
       where participant_id = $1 and privacy_domain_id = $2 and principal_id = $3
         and identity_subject_id = $4 and chain_id = $5 and wallet_binding_id = $6
         and binding_epoch = $7 and cancelled_at is null and consumed_at is null`,
      [...scopedOwnerParameters(owner), binding.bindingId, binding.epoch],
    );
  }
  return true;
}

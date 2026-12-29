import { createHash, randomBytes } from 'node:crypto';
import type { Pool } from 'pg';
import type { z } from 'zod';
import {
  walletRpcAudience,
  walletRpcChallengeMessage,
  walletRpcChallengeSchema,
  walletRpcLeaseClaimsSchema,
  walletRpcProtocol,
  type walletRpcChallengeRequest,
  type walletRpcIssueRequest,
  type WalletRpcLeaseClaims,
} from '../../../../packages/security-kernel/src/wallet-rpc.js';
import {
  configuredDurationMs,
  runtimeTestTtlPolicy,
} from '../../../../packages/security-kernel/src/test-ttl-policy.js';
import { lockAuthorityFence } from '../db/authority-fence.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { lockPublicationTarget } from '../db/runtime-publication/locks.js';
import { readWalletRpcSource, lockWalletRpcChallenge } from '../db/wallet-rpc/reads.js';
import {
  insertWalletRpcChallenge,
  consumeWalletRpcChallenge,
  insertWalletRpcLease,
} from '../db/wallet-rpc/writes.js';
import { localOperationId } from './local-operation-id.js';
import { readHumanPolicyPrediction } from './human-policy-prediction.js';
import { verifyHumanWalletAuthentication } from './wallet-rpc-crypto.js';
import type { RuntimeSnapshotPublisher } from './runtime-snapshot-publisher.js';

const hash = (value: Buffer | string) => createHash('sha256').update(value).digest();
const durationDigest = () => {
  const policy = runtimeTestTtlPolicy();
  return policy ? Buffer.from(policy.digest.slice(7), 'hex') : null;
};
const proofMaximumMs = () =>
  configuredDurationMs('walletRpcRequestProofMs', walletRpcProtocol.normalRequestProofMs);

/** Identity's dedicated wallet authentication owner. Browser cookies and
 * administrative role names never supply authentication for these operations. */
export class WalletRpcService {
  constructor(
    private readonly pool: Pool,
    private readonly sign: (claims: WalletRpcLeaseClaims) => Promise<string>,
    private readonly publisher: RuntimeSnapshotPublisher,
  ) {}

  async challenge(input: z.infer<typeof walletRpcChallengeRequest>) {
    return runScopedTransaction(
      this.pool,
      { ...input, actionIntentId: walletRpcProtocol.authenticationAction },
      localOperationId,
      async (client, operationId) => {
        await lockAuthorityFence(client, input.participantId, {
          participant: [{ id: input.participantId, write: true }],
        });
        const target = await lockPublicationTarget(client, [
          input.participantId,
          input.privacyDomainId,
          input.targetRuntimeId,
        ]);
        if (target.rowCount !== 1) throw new Error('Wallet RPC target unavailable');
        const source = await readWalletRpcSource(client, input);
        const now = BigInt(source.nowMs);
        const challenge = walletRpcChallengeSchema.parse({
          ...input,
          challengeId: localOperationId(),
          identitySubjectId: source.identitySubjectId,
          principalId: source.principalId,
          audience: walletRpcAudience(input.targetRuntimeId),
          walletAddress: source.walletAddress,
          chainId: source.chainId,
          walletEpoch: source.walletEpoch,
          issuedAtMs: now.toString(),
          expiresAtMs: (
            now +
            BigInt(
              configuredDurationMs('walletRpcChallengeMs', walletRpcProtocol.normalChallengeMs),
            )
          ).toString(),
          nonce: randomBytes(32).toString('hex'),
        });
        const message = walletRpcChallengeMessage(challenge);
        await insertWalletRpcChallenge(client, {
          challenge,
          message,
          operationId,
          durationPolicyDigest: durationDigest(),
        });
        return {
          challenge,
          message,
          signature: 'EIP191_PERSONAL_SIGN' as const,
          requestProofMaximumMs: proofMaximumMs(),
          permissionEffect: 'NONE' as const,
        };
      },
    );
  }

  async issue(input: z.infer<typeof walletRpcIssueRequest>) {
    return runScopedTransaction(
      this.pool,
      { ...input, actionIntentId: walletRpcProtocol.authenticationAction },
      localOperationId,
      async (client, operationId) => {
        await lockAuthorityFence(client, input.participantId, {
          participant: [{ id: input.participantId, write: true }],
        });
        const target = await lockPublicationTarget(client, [
          input.participantId,
          input.privacyDomainId,
          input.targetRuntimeId,
        ]);
        if (target.rowCount !== 1) throw new Error('Wallet RPC target unavailable');
        const row = await lockWalletRpcChallenge(client, input);
        const challenge = walletRpcChallengeSchema.parse(row.challengeDocument);
        const source = await readWalletRpcSource(client, {
          ...input,
          walletBindingId: row.walletBindingId,
        });
        const now = Number(source.nowMs);
        if (
          !Number.isSafeInteger(now) ||
          row.consumedLeaseId !== null ||
          BigInt(row.issuedAtMs) > BigInt(source.nowMs) ||
          BigInt(row.expiresAtMs) <= BigInt(source.nowMs) ||
          challenge.challengeId !== input.challengeId ||
          challenge.participantId !== input.participantId ||
          challenge.privacyDomainId !== input.privacyDomainId ||
          challenge.targetRuntimeId !== input.targetRuntimeId ||
          challenge.principalId !== source.principalId ||
          challenge.identitySubjectId !== source.identitySubjectId ||
          challenge.walletBindingId !== row.walletBindingId ||
          challenge.walletEpoch !== source.walletEpoch ||
          challenge.chainId !== source.chainId ||
          challenge.walletAddress !== source.walletAddress ||
          challenge.issuedAtMs !== row.issuedAtMs ||
          challenge.expiresAtMs !== row.expiresAtMs ||
          walletRpcChallengeMessage(challenge) !== row.message
        )
          throw new Error('Wallet challenge is no longer current');
        const prediction = await readHumanPolicyPrediction(
          client,
          input.participantId,
          input.privacyDomainId,
          source.identitySubjectId,
          now,
        );
        const verified = verifyHumanWalletAuthentication({
          prediction: prediction.input,
          walletBindingId: row.walletBindingId,
          message: row.message,
          signature: input.signature,
        });
        if (
          verified.principalId !== source.principalId ||
          verified.identitySubjectId !== source.identitySubjectId ||
          verified.sourceDigest !== prediction.input.sourceDigest
        )
          throw new Error('Wallet proof source changed');
        const configuredEnd =
          BigInt(source.nowMs) +
          BigInt(configuredDurationMs('walletRpcLeaseMs', walletRpcProtocol.normalLeaseMs));
        const parentEnd = BigInt(verified.validUntilNs) / 1_000_000n;
        const claims = walletRpcLeaseClaimsSchema.parse({
          iss: walletRpcProtocol.issuer,
          aud: challenge.audience,
          sub: source.identitySubjectId,
          jti: localOperationId(),
          version: walletRpcProtocol.version,
          participantId: input.participantId,
          privacyDomainId: input.privacyDomainId,
          targetRuntimeId: input.targetRuntimeId,
          principalId: source.principalId,
          principalEpoch: source.principalEpoch,
          participantEpoch: source.participantEpoch,
          walletBindingId: row.walletBindingId,
          walletEpoch: source.walletEpoch,
          chainId: source.chainId,
          walletAddress: source.walletAddress,
          iat: Math.floor(now / 1000),
          exp: Number((configuredEnd < parentEnd ? configuredEnd : parentEnd) / 1000n),
        });
        const token = await this.sign(claims);
        const afterSigning = await readWalletRpcSource(client, {
          ...input,
          walletBindingId: row.walletBindingId,
        });
        const current = await readHumanPolicyPrediction(
          client,
          input.participantId,
          input.privacyDomainId,
          source.identitySubjectId,
          Number(afterSigning.nowMs),
        );
        if (current.input.sourceDigest !== prediction.input.sourceDigest)
          throw new Error('Wallet authority changed during issuance');
        await consumeWalletRpcChallenge(client, { ...input, leaseId: claims.jti });
        await insertWalletRpcLease(client, {
          claims,
          challengeId: input.challengeId,
          tokenDigest: hash(token),
          sourceDigest: Buffer.from(verified.sourceDigest, 'hex'),
          sourceValidUntilNs: verified.validUntilNs,
          signature: Buffer.from(input.signature.slice(2), 'hex'),
          operationId,
          durationPolicyDigest: durationDigest(),
        });
        const publication = await this.publisher.refreshTargetSnapshot(
          client,
          input.participantId,
          { privacyDomainId: input.privacyDomainId, targetRuntimeId: input.targetRuntimeId },
        );
        const finalSource = await readWalletRpcSource(client, {
          ...input,
          walletBindingId: row.walletBindingId,
        });
        const completed = BigInt(finalSource.nowMs);
        if (
          completed < BigInt(source.nowMs) ||
          completed >= BigInt(claims.exp) * 1000n ||
          (prediction.nextTransitionNs !== undefined &&
            completed * 1_000_000n >= prediction.nextTransitionNs)
        )
          throw new Error('Wallet authentication expired during issuance');
        return {
          leaseId: claims.jti,
          token,
          tokenType: 'Bearer' as const,
          expiresAt: new Date(claims.exp * 1000).toISOString(),
          issuedAt: new Date(claims.iat * 1000).toISOString(),
          audience: claims.aud,
          publication,
          requestProofMaximumMs: proofMaximumMs(),
          authority: 'AUTHENTICATION_ONLY' as const,
          targetState: 'PUBLICATION_PENDING_INSTALLATION' as const,
        };
      },
    );
  }
}

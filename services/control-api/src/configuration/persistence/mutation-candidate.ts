import { setTimeout as delay } from 'node:timers/promises';
import type { Pool, PoolClient } from 'pg';
import {
  AuthorityFenceError,
  fenceBoundAuthorities,
} from '../../../../identity-service/src/db/authority-fence.js';
import { activateCiglProfilesSchema } from '../cigl/activation-contract.js';
import { preflightCiglPolicyRenewal } from '../cigl/policy-renewal-preflight.js';
import {
  MutationCandidateError,
  stageMutationCandidateInTransaction,
  type MutationCandidateContext,
} from '../../../../identity-service/src/db/mutation-candidate-store.js';
import { ConfigurationRepositoryError } from './types.js';
export type { MutationCandidateContext } from '../../../../identity-service/src/db/mutation-candidate-store.js';

function retryableCandidateRace(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error.code === '40001' ||
      error.code === '40P01' ||
      (error.code === 'P0001' &&
        'message' in error &&
        error.message === 'PC-DATA-6007' &&
        'where' in error &&
        typeof error.where === 'string' &&
        /^PL\/pgSQL function openpc\.runtime_artifact_new_use_allowed\(uuid,uuid,bytea\) line [0-9]+ at RAISE$/u.test(
          error.where,
        )))
  );
}

async function begin(client: PoolClient, context: MutationCandidateContext): Promise<void> {
  // Exact authority rows remain locked through commit; the unique proposal key
  // serializes concurrent inserts without a transaction-wide stale snapshot.
  await client.query('begin isolation level read committed');
  await client.query('set local row_security=on');
  await client.query(
    `select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true),openpc.assert_request_context(true)`,
    [
      context.participantId,
      context.privacyDomainId,
      context.authorization.sessionId,
      context.actionIntentId,
    ],
  );
}

/** Configuration transport adapter around the shared identity/control-store candidate owner. */
export async function stageMutationCandidate(
  pool: Pool,
  context: MutationCandidateContext,
): Promise<string> {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const client = await pool.connect();
    let discardClient = false;
    try {
      await begin(client, context);
      if (context.catalogOperationId === 'CFG-OP-ACTIVATE-CIGL-PROFILES') {
        const input = activateCiglProfilesSchema.parse(context.candidate);
        if (input.policyRenewal !== undefined) {
          await fenceBoundAuthorities(client, context.participantId, [
            {
              ...context.authorization,
              catalogOperationId: context.catalogOperationId,
              actionIntentId: context.actionIntentId,
              resourceId: context.resourceId,
            },
          ]);
          await preflightCiglPolicyRenewal(
            client,
            {
              participantId: context.participantId,
              privacyDomainId: context.privacyDomainId,
              principalId: context.authorization.principalId,
              operationId: context.authorization.sessionId,
              actionIntentId: context.actionIntentId,
              actionIntentDigest: context.actionIntentDigest,
              idempotencyKey: context.idempotencyKey,
              targetId: context.resourceId,
            },
            input,
          );
        }
      }
      const resourceId = await stageMutationCandidateInTransaction(client, context);
      await client.query('commit');
      return resourceId;
    } catch (error) {
      const rolledBack = await client.query('rollback').then(
        () => true,
        () => false,
      );
      discardClient = !rolledBack;
      if (error instanceof AuthorityFenceError)
        throw new ConfigurationRepositoryError('PC-AUTH-0005');
      if (error instanceof MutationCandidateError)
        throw new ConfigurationRepositoryError(error.code);
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505')
        throw new ConfigurationRepositoryError('PC-DATA-6007');
      if (!rolledBack || !retryableCandidateRace(error)) throw error;
      if (attempt === 2) throw new ConfigurationRepositoryError('PC-DATA-6007');
      process.stderr.write(
        JSON.stringify({
          event: 'configuration_candidate_retry',
          actionIntentId: context.actionIntentId,
          nextAttempt: attempt + 2,
          disposition: 'CONFIRMED_DATABASE_ROLLBACK_NO_CANDIDATE_EFFECT',
        }) + '\n',
      );
    } finally {
      client.release(discardClient);
    }
    // Release all locks before reconstructing the original authority/source
    // snapshot. The finite retry never changes the original business intent.
    await delay(50 * (attempt + 1));
  }
  throw new ConfigurationRepositoryError('PC-DATA-6007');
}

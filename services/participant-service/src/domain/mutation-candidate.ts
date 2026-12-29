import type { Pool, PoolClient } from 'pg';
import { storeParticipantCreationReview } from '../../../identity-service/src/db/participant-creation-continuation.js';
import {
  onboardingErrors,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

import { AuthorityFenceError } from '../../../identity-service/src/db/authority-fence.js';
import { fenceFoundationMutation } from '../../../identity-service/src/domain/foundation-mutation-fence.js';
import {
  MutationCandidateError,
  stageMutationCandidateInTransaction,
  type MutationCandidateContext,
} from '../../../identity-service/src/db/mutation-candidate-store.js';

import { ParticipantKernelError } from './participant-kernel.js';
import { participantBootstrapCreate } from '../contracts/first-administrator.js';

function retryableCandidateRace(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error.code === '40001' || error.code === '40P01')
  );
}

async function begin(client: PoolClient, context: MutationCandidateContext): Promise<void> {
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

/** Participant transport adapter around the shared control-store candidate owner. */
export async function stageParticipantMutationCandidate(
  pool: Pool,
  context: MutationCandidateContext,
): Promise<string> {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const client = await pool.connect();
    try {
      await begin(client, context);
      if (process.env.OPENPC_LOCAL_RUNTIME === '1') {
        const trustKeyFile = process.env.PARTICIPANT_INITIAL_PLATFORM_TRUST_KEY_FILE;
        if (!trustKeyFile) throw new ParticipantKernelError(onboardingErrors.unavailableAuthority);
        const foundation = await fenceFoundationMutation(client, {
          participantId: context.participantId,
          envelopeId: context.authorization.authorityEnvelopeId,
          trustKeyFile,
          actionIntentId: context.actionIntentId,
          catalogOperationId: context.catalogOperationId,
        });
        if (context.catalogOperationId === onboardingOperations.createParticipant) {
          const proposal = participantBootstrapCreate.parse(context.candidate);
          const root = proposal.firstAdministrator.administrationRoot;
          if (
            !root ||
            root.foundationPolicyDigest !== `sha256:${foundation.digest.toString('hex')}` ||
            Date.parse(root.validUntil) !== foundation.policy.validUntilMs
          )
            throw new ParticipantKernelError(onboardingErrors.unavailableAuthority);
        }
      }
      const resourceId = await stageMutationCandidateInTransaction(client, context);
      await storeParticipantCreationReview(client, context);
      await client.query('commit');
      return resourceId;
    } catch (error) {
      await client.query('rollback').catch(() => undefined);
      if (error instanceof AuthorityFenceError || error instanceof MutationCandidateError) {
        process.stderr.write(
          `${JSON.stringify({ boundary: 'participant_candidate', stage: error instanceof AuthorityFenceError ? 'authority_fence' : 'candidate_authority', code: error instanceof MutationCandidateError ? error.code : undefined })}\n`,
        );
        throw new ParticipantKernelError(
          error instanceof MutationCandidateError && error.code === 'PC-DATA-6007'
            ? 'PC-IDENTITY-1009'
            : onboardingErrors.unavailableAuthority,
        );
      }
      if (
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        error.code === '23505'
      ) {
        throw new ParticipantKernelError('PC-IDENTITY-1009');
      }
      if (!retryableCandidateRace(error)) throw error;
      if (attempt === 2) throw new ParticipantKernelError('PC-IDENTITY-1009');
    } finally {
      client.release();
    }
  }
  throw new ParticipantKernelError('PC-IDENTITY-1009');
}

import type { PoolClient } from 'pg';
import { onboardingOperations } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import {
  AuthorityFenceError,
  captureDurableAuthorities,
  type BoundAuthority,
  type DurableAuthority,
} from './authority-fence.js';
import type { MutationCandidateContext } from './mutation-candidate-store.js';

export async function storeParticipantCreationReview(
  client: PoolClient,
  context: MutationCandidateContext,
): Promise<void> {
  if (context.participantCreationReview === undefined) return;
  if (context.catalogOperationId !== onboardingOperations.createParticipant)
    throw new AuthorityFenceError();
  const [authority] = await captureDurableAuthorities(client, context.participantId, [
    {
      ...context.authorization,
      actionIntentId: context.actionIntentId,
      resourceId: context.resourceId,
    },
  ]);
  const saved = await client.query(
    `insert into control.participant_creation_continuation
      (candidate_id,participant_id,privacy_domain_id,purpose,principal_id,authority,encrypted_review)
     select mutation_candidate_id,participant_id,privacy_domain_id,'MAKER',maker_principal_id,$6::jsonb,$7
     from control.mutation_candidate where participant_id=$1 and privacy_domain_id=$2 and resource_id=$3
       and candidate_digest=$4 and maker_principal_id=$5 and catalog_operation_id=$8 and idempotency_key=$9
     on conflict (candidate_id,purpose) do nothing`,
    [
      context.participantId,
      context.privacyDomainId,
      context.resourceId,
      Buffer.from(context.candidateDigest.slice(7), 'hex'),
      context.authorization.principalId,
      JSON.stringify(authority),
      context.participantCreationReview,
      onboardingOperations.createParticipant,
      context.idempotencyKey,
    ],
  );
  // A retry may read the first custody record; it must never replace its private material.
  if (saved.rowCount !== 1) {
    const original = await client.query(
      `select 1 from control.participant_creation_continuation custody join control.mutation_candidate candidate on candidate.mutation_candidate_id=custody.candidate_id where custody.participant_id=$1 and custody.privacy_domain_id=$2 and custody.purpose='MAKER' and candidate.resource_id=$3 and candidate.candidate_digest=$4 and custody.principal_id=$5`,
      [
        context.participantId,
        context.privacyDomainId,
        context.resourceId,
        Buffer.from(context.candidateDigest.slice(7), 'hex'),
        context.authorization.principalId,
      ],
    );
    if (original.rowCount !== 1) throw new AuthorityFenceError();
  }
}

export async function participantCreationDurableAuthorities(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string },
  approvalRequestId: string,
  decisionRequired: boolean,
): Promise<readonly DurableAuthority[] | undefined> {
  const result = await client.query<{
    purpose: string;
    authority: DurableAuthority;
  }>(
    `select custody.purpose,custody.authority from control.approval_request request
     join control.mutation_candidate candidate on candidate.participant_id=request.participant_id and candidate.privacy_domain_id=request.privacy_domain_id and candidate.mutation_candidate_id=request.subject_id and candidate.candidate_digest=request.subject_digest
     join control.participant_creation_continuation custody on custody.candidate_id=candidate.mutation_candidate_id and custody.participant_id=candidate.participant_id and custody.privacy_domain_id=candidate.privacy_domain_id
     where request.participant_id=$1 and request.privacy_domain_id=$2 and request.approval_request_id=$3 and candidate.catalog_operation_id=$4 order by custody.purpose desc`,
    [
      scope.participantId,
      scope.privacyDomainId,
      approvalRequestId,
      onboardingOperations.createParticipant,
    ],
  );
  if (result.rowCount === 0) return undefined; // Legacy requests retain their original checks.
  const maker = result.rows.find((row) => row.purpose === 'MAKER');
  const checker = result.rows.find((row) => row.purpose === 'CHECKER');
  if (!maker || (decisionRequired && !checker)) throw new AuthorityFenceError();
  return [maker.authority, ...(decisionRequired && checker ? [checker.authority] : [])];
}

export async function captureParticipantCreationChecker(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string },
  approvalRequestId: string,
  checker: BoundAuthority,
): Promise<void> {
  const maker = await participantCreationDurableAuthorities(
    client,
    scope,
    approvalRequestId,
    false,
  );
  if (!maker) return;
  const [authority] = await captureDurableAuthorities(client, scope.participantId, [checker]);
  await client.query(
    `insert into control.participant_creation_continuation (candidate_id,participant_id,privacy_domain_id,purpose,principal_id,authority)
    select maker.candidate_id,maker.participant_id,maker.privacy_domain_id,'CHECKER',$4,$5::jsonb from control.participant_creation_continuation maker join control.approval_request request on request.participant_id=maker.participant_id and request.privacy_domain_id=maker.privacy_domain_id and request.subject_id=maker.candidate_id
    where maker.participant_id=$1 and maker.privacy_domain_id=$2 and request.approval_request_id=$3 and maker.purpose='MAKER' and request.checker_principal_id=$4 and request.maker_principal_id<>$4`,
    [
      scope.participantId,
      scope.privacyDomainId,
      approvalRequestId,
      checker.principalId,
      JSON.stringify(authority),
    ],
  );
}

/** SQL fragment for the exact, immutable maker custody; callers still fence fresh authority. */
export function participantCreationCustodySql(candidateAlias: string): string {
  if (!/^[a-z_]+$/u.test(candidateAlias)) throw new Error('Invalid candidate alias');
  return `(${candidateAlias}.catalog_operation_id='${onboardingOperations.createParticipant}' and exists(
    select 1 from control.participant_creation_continuation custody
    where custody.candidate_id=${candidateAlias}.mutation_candidate_id
      and custody.participant_id=${candidateAlias}.participant_id
      and custody.privacy_domain_id=${candidateAlias}.privacy_domain_id
      and custody.purpose='MAKER' and custody.principal_id=${candidateAlias}.maker_principal_id))`;
}

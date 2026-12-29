import type { PoolClient } from 'pg';

interface ChallengeScope {
  readonly participantId: string;
  readonly sessionId: string;
  readonly principalId: string;
  readonly actionIntentId: string;
  readonly resourceDigest: Buffer;
}

export function retireStepUpChallenges(client: PoolClient, scope: ChallengeScope) {
  return client.query(
    `update control.mfa_challenge set expires_at=clock_timestamp(),row_version=row_version+1
     where participant_id=$1 and session_id=$2 and principal_id=$3 and action_intent_id=$4
       and resource_digest=$5 and consumed_at is null and used_at is null
       and expires_at>clock_timestamp()`,
    [
      scope.participantId,
      scope.sessionId,
      scope.principalId,
      scope.actionIntentId,
      scope.resourceDigest,
    ],
  );
}

export async function retireUnusedStepUpAssertion(
  client: PoolClient,
  scope: ChallengeScope & { resourceId: string; challengeDigest: Buffer; rpIdHash: Buffer },
) {
  const result = await client.query<{ mfa_challenge_id: string; live: boolean }>(
    `select mfa_challenge_id, expires_at > clock_timestamp() as live
       from control.mfa_challenge
      where participant_id=$1 and session_id=$2 and principal_id=$3 and action_intent_id=$4
        and resource_digest=$5 and resource_id=$6 and challenge_digest=$7 and rp_id_hash=$8
        and consumed_at is null and used_at is null for update`,
    [
      scope.participantId,
      scope.sessionId,
      scope.principalId,
      scope.actionIntentId,
      scope.resourceDigest,
      scope.resourceId,
      scope.challengeDigest,
      scope.rpIdHash,
    ],
  );
  if (result.rows.length !== 1) return false;
  const original = result.rows[0]!;
  if (original.live)
    await client.query(
      `update control.mfa_challenge set expires_at=clock_timestamp(),row_version=row_version+1
        where participant_id=$1 and mfa_challenge_id=$2`,
      [scope.participantId, original.mfa_challenge_id],
    );
  return true;
}

export function insertStepUpChallenge(
  client: PoolClient,
  input: ChallengeScope & {
    readonly challengeDigest: Buffer;
    readonly rpIdHash: Buffer;
    readonly resourceId?: string;
    readonly expiresAt: Date;
    readonly proofMaxAgeMs: number;
    readonly answerExpiresAt?: Date;
    readonly durationPolicyDigest?: string;
  },
) {
  return client.query(
    `insert into control.mfa_challenge
      (participant_id,session_id,principal_id,action_intent_id,resource_digest,challenge_digest,
       rp_id_hash,expires_at,resource_id,verified_proof_max_age_ms,answer_expires_at,duration_policy_digest)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
    [
      input.participantId,
      input.sessionId,
      input.principalId,
      input.actionIntentId,
      input.resourceDigest,
      input.challengeDigest,
      input.rpIdHash,
      input.expiresAt,
      input.resourceId ?? null,
      input.proofMaxAgeMs,
      input.answerExpiresAt ?? null,
      input.durationPolicyDigest ?? null,
    ],
  );
}

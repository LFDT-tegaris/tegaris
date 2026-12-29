import type { PoolClient } from 'pg';
import { ContractError, policyErrors } from '../domain/errors.js';

/** Same producer order as disposition admission; try-locks never reverse-wait
 * behind a native issuer. Held only for the owning database transaction. */
export async function fenceActivationRecovery(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  occurrenceId: string,
) {
  const producers = await client.query<{ admitted: boolean }>(
    `select pg_try_advisory_xact_lock_shared(hashtextextended('module-admission:'||$1::text||':'||$2::text,0))
      and pg_try_advisory_xact_lock_shared(hashtextextended('openpc-policy-generations:'||$1::text||':'||$2::text,0))
      and pg_try_advisory_xact_lock(hashtextextended('evidence-lifecycle:'||$1::text,0)) as admitted`,
    [participantId, privacyDomainId],
  );
  if (producers.rows[0]?.admitted !== true) throw new ContractError(policyErrors.invalidSemantics);
  const targets = await client.query<{ admitted: boolean }>(
    `select pg_try_advisory_xact_lock(hashtextextended('runtime-target-disposition:'||
       participant_id::text||':'||privacy_domain_id::text||':'||runtime_target_id::text,0)) as admitted
     from control.policy_activation_occurrence_target
     where participant_id=$1 and privacy_domain_id=$2 and activation_occurrence_id=$3
     order by runtime_target_id`,
    [participantId, privacyDomainId, occurrenceId],
  );
  if (!targets.rowCount || targets.rows.some((row) => !row.admitted))
    throw new ContractError(policyErrors.invalidSemantics);
}

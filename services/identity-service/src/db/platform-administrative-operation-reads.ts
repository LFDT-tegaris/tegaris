import type { PoolClient } from 'pg';

export async function readAdministrativeAction(client: PoolClient, actionIntentId: string) {
  const result = await client.query<{ resource_type: string; operation_class: string }>(
    'select resource_type,operation_class from control.action_intent where action_intent_id=$1',
    [actionIntentId],
  );
  return result.rowCount === 1 ? result.rows[0] : undefined;
}

export async function hasOwnedPlatformContext(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
) {
  const result = await client.query(
    `select 1 from control.platform_context p
    join control.participant owner on owner.participant_id=p.owner_participant_id
    where p.owner_participant_id=$1 and owner.root_privacy_domain_id=$2 and p.state='ACTIVE'`,
    [participantId, privacyDomainId],
  );
  return result.rowCount === 1;
}

export async function hasOwnedActiveFoundationPolicy(
  client: PoolClient,
  participantId: string,
  resourceId: string,
  privacyDomainId: string,
) {
  const result = await client.query(
    `select 1 from control.foundation_policy policy
    join control.participant participant on participant.participant_id=policy.participant_id
    where policy.participant_id=$1 and policy.policy_id::text=$2 and policy.state='ACTIVE'
      and participant.root_privacy_domain_id=$3::uuid`,
    [participantId, resourceId, privacyDomainId],
  );
  return result.rowCount === 1;
}

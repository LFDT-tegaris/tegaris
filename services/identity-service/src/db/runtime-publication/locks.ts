import type { PoolClient } from 'pg';

export function lockPublicationTarget(client: PoolClient, parameters: [string, string, string]) {
  return client.query(
    `select runtime_target_id from control.runtime_target
       where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 for share`,
    parameters,
  );
}

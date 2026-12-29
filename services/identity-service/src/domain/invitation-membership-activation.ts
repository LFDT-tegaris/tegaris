import type { PoolClient } from 'pg';
import { IdentityKernelError } from './identity-errors.js';

/** Activate an accepted member without creating or implying an authority grant. */
export async function activateInvitedMember(
  client: PoolClient,
  input: {
    participantId: string;
    principalId: string;
    state: string;
    epoch: string;
  },
): Promise<string> {
  if (input.state === 'ACTIVE') return input.epoch;
  if (input.state !== 'PROVISIONED') throw new IdentityKernelError('PC-AUTH-0002');
  const result = await client.query<{ authority_epoch: string }>(
    `update control.principal set state='ACTIVE',authority_epoch=authority_epoch+1,
      row_version=row_version+1,updated_at=clock_timestamp()
     where participant_id=$1 and principal_id=$2 and state='PROVISIONED' and authority_epoch=$3
     returning authority_epoch::text`,
    [input.participantId, input.principalId, input.epoch],
  );
  if (result.rowCount !== 1 || !result.rows[0]) throw new IdentityKernelError('PC-AUTH-0002');
  return result.rows[0].authority_epoch;
}

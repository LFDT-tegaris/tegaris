import type { PoolClient } from 'pg';

import { assertPlatformBootstrapActor } from './bootstrap-authority.js';
import { IdentityKernelError } from './identity-errors.js';
import type { SessionSnapshot } from './identity-kernel.js';
import { verifyCurrentInitialPlatformGrant } from './platform-initial-grant-verifier.js';
import type { InitialPlatformConfig } from './platform-initial-store.js';
import { platformProvisioningResourceScope } from './platform-provisioning-scope.js';

/** The setup ceremony uses the already installed, signed operator grant, not a new policy grant. */
export async function assertFoundationCeremonyActor(
  client: PoolClient,
  config: InitialPlatformConfig,
  session: SessionSnapshot,
): Promise<void> {
  if (session.contextMode !== 'PLATFORM' || session.participantId !== config.participantId)
    throw new IdentityKernelError('PC-AUTH-0002');
  await assertPlatformBootstrapActor(
    client,
    session.participantId,
    session.principalId,
    session.sessionId,
  );
  const grants = await client.query<{ assignment_id: string; envelope_id: string }>(
    `select assignment.assignment_id,envelope.authority_envelope_id envelope_id
     from control.assignment assignment join control.authority_envelope envelope
      on envelope.participant_id=assignment.participant_id and envelope.authority_envelope_id=assignment.authority_envelope_id
     join control.session session on session.participant_id=assignment.participant_id and session.principal_id=assignment.principal_id
     where assignment.participant_id=$1 and assignment.principal_id=$2 and session.session_id=$3
      and session.state='ACTIVE' and session.session_epoch=$4 and session.participant_epoch=$5 and session.authority_epoch=$6
      and assignment.state='ACTIVE' and assignment.valid_during @> clock_timestamp()
      and $7=any(assignment.resource_ids) and $7=any(envelope.resource_ids)
      and envelope.principal_id=assignment.principal_id and envelope.state='ACTIVE'
      and envelope.valid_from<=clock_timestamp() and (envelope.valid_until is null or envelope.valid_until>clock_timestamp())`,
    [
      session.participantId,
      session.principalId,
      session.sessionId,
      session.sessionEpoch,
      session.participantEpoch,
      session.authorityEpoch,
      platformProvisioningResourceScope,
    ],
  );
  if (grants.rowCount !== 1) throw new IdentityKernelError('PC-AUTH-0002');
  const grant = grants.rows[0]!;
  const policy = await verifyCurrentInitialPlatformGrant(client, {
    participantId: session.participantId,
    principalId: session.principalId,
    envelopeId: grant.envelope_id,
    assignmentId: grant.assignment_id,
    trustKeyFile: config.trustKeyFile,
  });
  if (!policy) throw new IdentityKernelError('PC-AUTH-0002');
}

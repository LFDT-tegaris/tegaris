import type { PoolClient } from 'pg';
import { bootstrapSourceProposal } from './participant-bootstrap-lifecycle.js';

/** Read only the nominees of the source's committed creation, under its target privacy scope. */
export async function readParticipantCreationProgress(
  client: PoolClient,
  source: string,
  sourcePrivacy: string,
  target: string,
) {
  const proposal = await bootstrapSourceProposal(client, source, target);
  const context = (participant: string, privacy: string) =>
    client.query(
      `select openpc.set_request_context('PARTICIPANT',$1,$2,current_setting('openpc.operation_id')::uuid,current_setting('openpc.action_intent_id'),true)`,
      [participant, privacy],
    );
  await context(target, proposal.privacyDomainId);
  const result = await client.query<{
    invitationId: string;
    state: string;
    tokenVersion: string;
    expiresAt: string;
  }>(
    `select invitee.invitation_id::text "invitationId",
      case when invitee.state='INVITED' and invitation.expires_at<=clock_timestamp() then 'EXPIRED' else invitee.state end state,
      invitation.token_version::text "tokenVersion",invitation.expires_at::text "expiresAt"
     from control.participant_bootstrap_invitee invitee
     join control.participant_invitation invitation on invitation.participant_id=invitee.participant_id and invitation.invitation_id=invitee.invitation_id
     where invitee.participant_id=$1 and invitee.mandate_id=$2 order by invitee.position`,
    [target, proposal.mandateId],
  );
  await context(source, sourcePrivacy);
  return result.rows;
}

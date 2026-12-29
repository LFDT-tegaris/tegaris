import type { PoolClient } from 'pg';
import type { BootstrapIssuanceAuthority } from '../../../identity-service/src/domain/bootstrap-authority.js';
import {
  twoInitialAdministratorsProposal,
  type FirstAdministratorProposal,
} from '../contracts/first-administrator.js';
import { ParticipantKernelError } from './participant-errors.js';

/** Issue both links under the same approved custody record and shared role. */
export async function createInitialAdministratorInvitations(
  client: PoolClient,
  input: {
    participantId: string;
    proposal: FirstAdministratorProposal;
    authority: BootstrapIssuanceAuthority;
    createdAt: Date;
    expiresAt: Date;
  },
): Promise<readonly string[]> {
  const proposal = twoInitialAdministratorsProposal.parse(input.proposal);
  const second = proposal.secondAdministrator;
  if (!proposal.recipientEmail || !second || !input.authority.signers[0])
    throw new ParticipantKernelError('PC-IDENTITY-1005');
  const nominees = [
    {
      invitationId: proposal.invitationId,
      displayName: proposal.displayName,
      recipientEmail: proposal.recipientEmail,
      tokenDigest: proposal.tokenDigest,
    },
    second,
  ];
  const ttlSeconds = Math.ceil(proposal.configuration['participant.first_admin_invite_ttl'] / 1000);
  for (const [index, nominee] of nominees.entries()) {
    await client.query(
      `insert into control.participant_invitation
      (invitation_id,participant_id,privacy_domain_id,display_name,recipient_issuer,recipient_email,recipient_audience,intended_role_id,
       created_by_principal_id,bootstrap_mandate_id,bootstrap_platform_participant_id,expires_at,last_mutation_operation_id,created_at)
      values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [
        nominee.invitationId,
        input.participantId,
        proposal.privacyDomainId,
        nominee.displayName,
        proposal.recipientIssuer,
        nominee.recipientEmail,
        proposal.recipientAudience,
        proposal.roleId,
        input.authority.signers[0].principalId,
        proposal.mandateId,
        input.authority.participantId,
        input.expiresAt,
        input.authority.operationId,
        input.createdAt,
      ],
    );
    await client.query(
      `insert into control.participant_bootstrap_invitee(invitation_id,mandate_id,participant_id,privacy_domain_id,position)
       values($1,$2,$3,$4,$5)`,
      [
        nominee.invitationId,
        proposal.mandateId,
        input.participantId,
        proposal.privacyDomainId,
        index + 1,
      ],
    );
    await client.query(
      `insert into control.participant_invitation_token
      (participant_id,privacy_domain_id,invitation_id,token_version,token_digest,ttl_seconds,expires_at,operation_id,created_at)
      values($1,$2,$3,1,$4,$5,$6,$7,$8)`,
      [
        input.participantId,
        proposal.privacyDomainId,
        nominee.invitationId,
        Buffer.from(nominee.tokenDigest.slice(7), 'hex'),
        ttlSeconds,
        input.expiresAt,
        input.authority.operationId,
        input.createdAt,
      ],
    );
  }
  await client.query('set constraints control.invitation_current_token immediate');
  return nominees.map((nominee) => nominee.invitationId);
}

import type { PoolClient } from 'pg';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { authorityReadPaths } from '../db/authority-read-paths.js';
import { IdentityKernelError } from './identity-errors.js';

export interface InvitationCatalogueQuery {
  readonly search: string;
  readonly state: 'ALL' | 'PENDING' | 'EXPIRED' | 'REVOKED' | 'ACCEPTED';
  readonly after?: string;
}
const candidateLimit = 16_384;

/** Discovery only: each result still needs the ordinary resource authorization and fence. */
export async function invitationCatalogueCandidates(
  client: PoolClient,
  participantId: string,
  principalId: string,
  privacyDomainId: string,
  sessionId: string,
  query: InvitationCatalogueQuery,
) {
  const result = await client.query<{ id: string }>(
    `select invitation_id::text id from control.participant_invitation
     where participant_id=$1 and privacy_domain_id=$2
       and ($3='ALL' or (case when state='PENDING' and expires_at<=statement_timestamp() then 'EXPIRED' else state end)=$3)
       and (strpos(lower(display_name),lower($4))>0 or strpos(lower(coalesce(recipient_email,recipient_subject,'')),lower($4))>0 or strpos(invitation_id::text,lower($4))>0)
       and ($5::uuid is null or invitation_id>$5::uuid)
     order by invitation_id limit $6`,
    [
      participantId,
      privacyDomainId,
      query.state,
      query.search,
      query.after ?? null,
      candidateLimit + 1,
    ],
  );
  if (result.rows.length > candidateLimit)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  if (!result.rows.length) return [];
  const paths = await authorityReadPaths(
    client,
    participantId,
    principalId,
    privacyDomainId,
    onboardingActions.readParticipant,
    result.rows.map((row) => row.id),
    'LOW',
    sessionId,
  );
  const readable = new Set(paths.rows.map((path) => path.resource_id));
  return result.rows.filter((row) => readable.has(row.id)).map((row) => row.id);
}

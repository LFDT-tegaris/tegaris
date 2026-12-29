import type { PoolClient } from 'pg';
import type { VerifiedOidcIdentity } from '../domain/trust-adapter.js';
import type { ExplorerRegistration } from './registration.js';

export interface ExplorerOidcCandidate {
  readonly participant_id: string;
  readonly principal_id: string;
  readonly identity_subject_id: string;
  readonly credential_id: string;
  readonly credential_revision: string;
  readonly conflicting: boolean;
}

/** Call only after confirming provider proof and consumption of the browser
 * authorization state. The owner filters to registered participants before
 * sorting, so long membership histories cannot hide an eligible participant.
 */
export async function readExplorerOidcCandidates(
  client: PoolClient,
  identity: VerifiedOidcIdentity,
  registration: ExplorerRegistration,
): Promise<readonly ExplorerOidcCandidate[]> {
  if (
    identity.proofEvidence === undefined ||
    identity.issuer !== registration.oidc_issuer ||
    identity.audience !== registration.oidc_client_id ||
    identity.authorizedParty !== registration.oidc_client_id ||
    !(identity.expiresAt.getTime() > Date.now())
  )
    return [];
  await client.query('set local role openpc_identity_binding_resolver');
  const result = await client.query<ExplorerOidcCandidate>(
    'select * from openpc.find_explorer_oidc_contexts($1,$2,$3,$4::uuid[])',
    [
      identity.issuer,
      identity.subject,
      identity.audience,
      registration.participants.map(({ participant_id }) => participant_id),
    ],
  );
  await client.query('reset role');
  return result.rows;
}

export const ExplorerMembershipStatus = {
  Absent: 'absent',
  Ineligible: 'ineligible',
  Ready: 'ready',
  Unavailable: 'unavailable',
} as const;

type Readiness =
  | { status: typeof ExplorerMembershipStatus.Ineligible }
  | { status: typeof ExplorerMembershipStatus.Unavailable }
  | { status: typeof ExplorerMembershipStatus.Ready; displayName: string; binding: Buffer };

export async function selectExplorerOidcMembership(
  candidates: readonly ExplorerOidcCandidate[],
  registration: ExplorerRegistration,
  resolveCurrentReadiness: (
    candidate: ExplorerOidcCandidate,
    scope: ExplorerRegistration['participants'][number],
  ) => Promise<Readiness>,
) {
  for (const candidate of candidates) {
    const scope = registration.participants.find(
      ({ participant_id }) => participant_id === candidate.participant_id,
    );
    if (!scope) return { status: ExplorerMembershipStatus.Unavailable };
    const readiness = await resolveCurrentReadiness(candidate, scope);
    if (readiness.status === ExplorerMembershipStatus.Ineligible) continue;
    if (candidate.conflicting || readiness.status === ExplorerMembershipStatus.Unavailable) {
      return { status: ExplorerMembershipStatus.Unavailable };
    }
    return { ...readiness, scope, candidate };
  }
  return { status: ExplorerMembershipStatus.Absent };
}

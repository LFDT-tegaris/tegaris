import { timingSafeEqual } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { localOperationId } from '../domain/local-operation-id.js';
import { ExplorerModuleAvailability, readExplorerInstallation } from './module-availability.js';
import { ExplorerMembershipStatus, type ExplorerOidcCandidate } from './oidc-memberships.js';
import type { ExplorerRegistration } from './registration.js';
import type { ObserveExplorerTarget } from './target-observation.js';

type TargetScope = ExplorerRegistration['participants'][number];

export async function readActiveExplorerMember(
  client: PoolClient,
  candidate: Pick<
    ExplorerOidcCandidate,
    'principal_id' | 'identity_subject_id' | 'credential_id' | 'credential_revision'
  >,
  scope: TargetScope,
  registration: Pick<ExplorerRegistration, 'oidc_issuer' | 'oidc_client_id'>,
) {
  const result = await client.query<{
    display_name: string;
    valid_until: Date | null;
    current_time: Date;
  }>(
    `select p.display_name, c.valid_until, statement_timestamp() as current_time
     from control.participant_membership m
     join control.participant p using (participant_id)
     join control.principal u on u.participant_id = m.participant_id
       and u.principal_id = m.membership_id
     join control.privacy_domain d on d.participant_id = m.participant_id
       and d.privacy_domain_id = $5
     join control.credential c on c.participant_id = m.participant_id
       and c.principal_id = m.membership_id and c.credential_id = $6
     where m.participant_id = $1 and m.membership_id = $2 and m.identity_subject_id = $3
       and c.issuer = $7 and c.audience = $8
       and c.row_version = $4 and c.credential_epoch > 0 and c.kind = 'OIDC_SUBJECT' and c.state = 'ACTIVE'
       and c.valid_from <= statement_timestamp()
       and (c.valid_until is null or c.valid_until > statement_timestamp())
       and p.state = 'ACTIVE' and p.archived_at is null and u.kind = 'USER'
       and u.state = 'ACTIVE' and d.state = 'ACTIVE'`,
    [
      scope.participant_id,
      candidate.principal_id,
      candidate.identity_subject_id,
      candidate.credential_revision,
      scope.privacy_domain_id,
      candidate.credential_id,
      registration.oidc_issuer,
      registration.oidc_client_id,
    ],
  );
  return result.rows.length === 1 ? result.rows[0] : undefined;
}

/** Check the local owners first, then read the serving target after releasing
 * the database locks. Final login binding and every later release recheck the
 * selected context independently.
 */
export async function resolveExplorerMembershipReadiness(
  pool: Pool,
  registration: ExplorerRegistration,
  candidate: ExplorerOidcCandidate,
  scope: TargetScope,
  verifyRelease: RetainedModuleReleaseVerifier | undefined,
  readServingTarget: ObserveExplorerTarget,
) {
  const member = await runScopedTransaction(
    pool,
    {
      participantId: scope.participant_id,
      privacyDomainId: scope.privacy_domain_id,
      actionIntentId: onboardingActions.createSession,
    },
    localOperationId,
    async (client) => {
      const member = await readActiveExplorerMember(client, candidate, scope, registration);
      if (!member) return undefined;
      const installation = await readExplorerInstallation(
        client,
        registration,
        scope,
        verifyRelease,
      );
      return { displayName: member.display_name, installation };
    },
  );
  if (!member) return { status: ExplorerMembershipStatus.Ineligible } as const;
  const { installation, displayName } = member;
  if (
    installation.status === ExplorerModuleAvailability.Absent ||
    installation.status === ExplorerModuleAvailability.Inactive
  ) {
    return { status: ExplorerMembershipStatus.Ineligible } as const;
  }
  if (installation.status !== ExplorerModuleAvailability.VerifiedInstallation) {
    return { status: ExplorerMembershipStatus.Unavailable } as const;
  }
  const target = await readServingTarget(registration, {
    ...scope,
    identity_subject_id: candidate.identity_subject_id,
    principal_id: candidate.principal_id,
    explorer_binding: installation.binding,
  });
  if (
    !target ||
    target.participantId !== scope.participant_id ||
    target.privacyDomainId !== scope.privacy_domain_id ||
    target.principalId !== candidate.principal_id ||
    target.identitySubjectId !== candidate.identity_subject_id ||
    target.targetId !== scope.target_id ||
    target.chainId !== registration.chain_id ||
    target.genesisHash !== registration.genesis_hash ||
    !(target.validUntil.getTime() > Date.now()) ||
    target.installationBinding.length !== installation.binding.length ||
    !timingSafeEqual(target.installationBinding, installation.binding)
  ) {
    return { status: ExplorerMembershipStatus.Unavailable } as const;
  }
  return {
    status: ExplorerMembershipStatus.Ready,
    displayName,
    binding: installation.binding,
  } as const;
}

import type { Pool } from 'pg';

import { runScopedTransaction } from '../db/scoped-transaction.js';
import { localOperationId } from './local-operation-id.js';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { maximumAuthenticationAgeMs } from './initial-administrator-enrollment.js';

/** Read presentation data only within the authenticated session's existing scope. */
export async function sessionPresentation(
  pool: Pool,
  session: {
    participantId: string;
    principalId: string;
    sessionId: string;
    privacyDomainId?: string;
  },
) {
  return runScopedTransaction(
    pool,
    {
      participantId: session.participantId,
      actionIntentId: onboardingActions.createSession,
      ...(session.privacyDomainId ? { privacyDomainId: session.privacyDomainId } : {}),
    },
    localOperationId,
    async (client) => {
      const result = await client.query<{
        principalName: string;
        principalKind: 'USER' | 'WALLET' | 'WORKLOAD' | 'PLATFORM_OPERATOR';
        participantName: string;
        privacyDomainName: string | null;
        hasActiveAuthenticator: boolean;
        hasAuthenticatorHistory: boolean;
        oidcAuthenticatedAt: Date | null;
      }>(
        `select principal.display_label as "principalName", principal.kind as "principalKind",
              participant.display_name as "participantName", privacy.domain_name as "privacyDomainName",
              exists(select 1 from control.credential c where c.participant_id=principal.participant_id
                and c.principal_id=principal.principal_id and c.kind='WEBAUTHN' and c.state='ACTIVE'
                and c.valid_from<=clock_timestamp() and (c.valid_until is null or c.valid_until>clock_timestamp())) as "hasActiveAuthenticator",
              exists(select 1 from control.credential c where c.participant_id=principal.participant_id
                and c.principal_id=principal.principal_id and c.kind='WEBAUTHN') as "hasAuthenticatorHistory",
              session.oidc_authenticated_at as "oidcAuthenticatedAt"
         from control.principal principal
         join control.participant participant on participant.participant_id=principal.participant_id
         join control.session session on session.participant_id=principal.participant_id
           and session.principal_id=principal.principal_id and session.session_id=$4::uuid
         left join control.privacy_domain privacy on privacy.participant_id=principal.participant_id
           and privacy.privacy_domain_id=$3::uuid
        where principal.participant_id=$1::uuid and principal.principal_id=$2::uuid`,
        [
          session.participantId,
          session.principalId,
          session.privacyDomainId ?? null,
          session.sessionId,
        ],
      );
      const row = result.rows[0];
      if (!row) return undefined;
      const age = row.oidcAuthenticatedAt
        ? Date.now() - row.oidcAuthenticatedAt.getTime()
        : Infinity;
      return {
        principalName: row.principalName,
        principalKind: row.principalKind,
        participantName: row.participantName,
        privacyDomainName: row.privacyDomainName,
        authenticatorStatus: row.hasActiveAuthenticator
          ? 'READY'
          : row.hasAuthenticatorHistory
            ? 'RECOVERY_REQUIRED'
            : 'SETUP_REQUIRED',
        oidcAuthenticationFresh: age >= 0 && age <= maximumAuthenticationAgeMs,
      };
    },
  );
}

import { canSelectParticipantContext } from './participant-context-eligibility.js';
import type { Pool } from 'pg';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { IdentityKernel, IdentityKernelError } from './identity-kernel.js';
import type { SessionSnapshot } from './identity-kernel.js';
import { localOperationId } from './local-operation-id.js';
import { currentPlatformEnvelopeSql } from '../db/current-platform-envelope.js';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { verifyCurrentInitialParticipantAuthority } from './initial-participant-authority-verifier.js';
import { hasParticipantWorkbenchAccess } from './participant-workbench-access.js';
import { localParticipantSessionPolicy } from './participant-session-policy.js';

/** Resolve context from the authenticated session and its own Participant, never a deployment's seed tenant. */
export async function sessionPrivacyContext(
  pool: Pool,
  kernel: IdentityKernel,
  sessionToken: string,
): Promise<string> {
  const session = await kernel.sessionSnapshot(sessionToken);
  return sessionPrivacyContextForSession(pool, session);
}

/** Internal owner helper; the caller has validated this request's session. */
export async function sessionPrivacyContextForSession(
  pool: Pool,
  session: SessionSnapshot,
): Promise<string> {
  if (session.contextMode === 'PARTICIPANT' && session.privacyDomainId)
    return session.privacyDomainId;
  return runScopedTransaction(
    pool,
    { participantId: session.participantId, actionIntentId: onboardingActions.createSession },
    localOperationId,
    async (client) => {
      const row = (
        await client.query<{ privacy_domain_id: string }>(
          `select privacy.privacy_domain_id from control.participant participant
      join control.privacy_domain privacy on privacy.participant_id=participant.participant_id and privacy.privacy_domain_id=participant.root_privacy_domain_id
      where participant.participant_id=$1 and participant.state='ACTIVE' and privacy.state='ACTIVE'`,
          [session.participantId],
        )
      ).rows[0];
      if (!row) throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
      return row.privacy_domain_id;
    },
  );
}

/** Discovery hints from current direct authority, matching the supported context
 * entry owner. Selection still revalidates the session and grants.
 * Domain existence alone does not make a context visible. */
export async function availableSessionPrivacyContexts(
  pool: Pool,
  kernel: IdentityKernel,
  sessionToken: string,
): Promise<readonly { participantId: string; privacyDomainId: string }[]> {
  const session = await kernel.sessionSnapshot(sessionToken);
  return availableSessionPrivacyContextsForSession(pool, kernel, session);
}

/** Discovery still verifies each grant and current scoped state. */
export async function availableSessionPrivacyContextsForSession(
  pool: Pool,
  kernel: IdentityKernel,
  session: SessionSnapshot,
): Promise<readonly { participantId: string; privacyDomainId: string }[]> {
  return runScopedTransaction(
    pool,
    {
      participantId: session.participantId,
      actionIntentId: onboardingActions.createSession,
      ...(session.privacyDomainId ? { privacyDomainId: session.privacyDomainId } : {}),
    },
    localOperationId,
    async (client, operationId) => {
      const result = await client.query<{
        participantId: string;
        privacyDomainId: string;
        assignmentId: string;
        envelopeId: string;
        principalKind: string;
        representation: string;
      }>(
        `select distinct privacy.participant_id::text "participantId",privacy.privacy_domain_id::text "privacyDomainId",
          a.assignment_id::text "assignmentId",e.authority_envelope_id::text "envelopeId",
          principal.kind::text "principalKind",e.representation
         from control.privacy_domain privacy
         join control.principal principal on principal.participant_id=privacy.participant_id
          and principal.principal_id=$2::text::uuid and principal.state='ACTIVE'
         join control.assignment a on a.participant_id=privacy.participant_id and a.principal_id=$2::text::uuid
          and a.state='ACTIVE' and a.valid_during @> clock_timestamp()
          and privacy.privacy_domain_id::text=any(a.privacy_domain_ids)
          and $4=any(a.action_intent_ids)
          and openpc.administration_resource_permits(a.resource_ids,$1::text,$4,$1::text::uuid,$2::uuid,$3::uuid,a.authority_envelope_id)
          and openpc.assignment_role_permits(a.participant_id,a.role_id,$4)
          and openpc.assignment_group_permits(a.participant_id,a.authority_group_id,a.principal_id,a.valid_during)
         join control.authority_envelope e on e.participant_id=a.participant_id
          and e.authority_envelope_id=a.authority_envelope_id and e.state='ACTIVE'
          and ${currentPlatformEnvelopeSql('e')}
          and e.valid_from<=clock_timestamp() and (e.valid_until is null or e.valid_until>clock_timestamp())
          and privacy.privacy_domain_id::text=any(e.privacy_domain_ids)
          and $4=any(e.action_intent_ids)
          and openpc.administration_resource_permits(e.resource_ids,$1::text,$4,$1::text::uuid,$2::uuid,$3::uuid,e.authority_envelope_id)
         where privacy.participant_id=$1::text::uuid and privacy.state='ACTIVE'
         order by "privacyDomainId"`,
        [
          session.participantId,
          session.principalId,
          session.sessionId,
          onboardingActions.createSession,
        ],
      );
      const verified: typeof result.rows = [];
      const workbenchAccess = new Map<string, boolean>();
      for (const row of result.rows) {
        if (!canSelectParticipantContext(row.principalKind)) continue;
        await client.query(
          `select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true),openpc.assert_request_context(true)`,
          [
            session.participantId,
            row.privacyDomainId,
            operationId,
            onboardingActions.createSession,
          ],
        );
        try {
          await verifyCurrentInitialParticipantAuthority(client, kernel, {
            participantId: session.participantId,
            principalId: session.principalId,
            envelopeId: row.envelopeId,
            assignmentId: row.assignmentId,
          });
          if (row.principalKind === 'USER' && row.representation !== 'RECOVERY_V1') {
            const sessionPolicy = localParticipantSessionPolicy();
            if (!sessionPolicy)
              throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
            await sessionPolicy(client, session.participantId, row.envelopeId);
            let eligible = workbenchAccess.get(row.privacyDomainId);
            if (eligible === undefined) {
              eligible = await hasParticipantWorkbenchAccess(client, kernel, {
                participantId: session.participantId,
                privacyDomainId: row.privacyDomainId,
                principalId: session.principalId,
              });
              workbenchAccess.set(row.privacyDomainId, eligible);
            }
            if (!eligible) continue;
          }
          verified.push(row);
        } catch (error) {
          if (
            !(error instanceof IdentityKernelError) ||
            error.code !== onboardingErrors.invalidAuthentication
          )
            throw error;
        }
      }
      await client.query(
        `select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,$5),openpc.assert_request_context($5)`,
        [
          session.participantId,
          session.privacyDomainId ?? null,
          operationId,
          onboardingActions.createSession,
          !!session.privacyDomainId,
        ],
      );
      return [
        ...new Map(
          verified.map((row) => [
            row.privacyDomainId,
            { participantId: row.participantId, privacyDomainId: row.privacyDomainId },
          ]),
        ).values(),
      ];
    },
  );
}

import type { PoolClient } from 'pg';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { currentPlatformEnvelopeSql } from '../db/current-platform-envelope.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  verifyCurrentInitialParticipantAuthority,
  type InitialParticipantGrantVerifier,
} from './initial-participant-authority-verifier.js';
import { hasParticipantWorkbenchAccess } from './participant-workbench-access.js';

export interface SessionEntryAuthority {
  representation: string;
  assignment_id: string;
  assignment_row_version: string;
  authority_envelope_id: string;
  envelope_epoch: string;
  participant_epoch: string;
  principal_epoch: string;
  delegation_epoch: string;
}

const maxSessionEntryPaths = 64;

/** Select a complete verified path, rather than trusting the first matching row. */
export async function selectSessionEntryAuthority(
  client: PoolClient,
  verifier: InitialParticipantGrantVerifier,
  input: { participantId: string; privacyDomainId: string; principalId: string; sessionId: string },
  authorizePath?: (candidate: SessionEntryAuthority) => Promise<void>,
): Promise<SessionEntryAuthority> {
  const candidates = await client.query<SessionEntryAuthority>(
    `select ae.representation,a.assignment_id,a.row_version::text assignment_row_version,
       ae.authority_envelope_id,ae.authority_epoch::text envelope_epoch,
       participant.authority_epoch::text participant_epoch,principal.authority_epoch::text principal_epoch,
       coalesce((select max(candidate.delegation_epoch) from control.assignment candidate
         where candidate.participant_id=$1::text::uuid and candidate.principal_id=$3::text::uuid
           and candidate.state='ACTIVE' and candidate.valid_during @> clock_timestamp()),0)::text delegation_epoch
     from control.privacy_domain privacy
     join control.participant participant on participant.participant_id=privacy.participant_id and participant.state='ACTIVE'
     join control.principal principal on principal.participant_id=privacy.participant_id
       and principal.principal_id=$3::text::uuid and principal.state='ACTIVE'
     join control.assignment a on a.participant_id=privacy.participant_id and a.principal_id=principal.principal_id
       and a.state='ACTIVE' and a.valid_during @> clock_timestamp() and $2::text=any(a.privacy_domain_ids)
     join control.authority_envelope ae on ae.participant_id=a.participant_id
       and ae.authority_envelope_id=a.authority_envelope_id and ae.state='ACTIVE'
       and ${currentPlatformEnvelopeSql('ae', false, true)}
       and ae.valid_from<=clock_timestamp() and (ae.valid_until is null or ae.valid_until>clock_timestamp())
       and $2::text=any(ae.privacy_domain_ids)
       and (case when ae.representation='RECOVERY_V1' then '${onboardingActions.readEffectiveAccess}' else '${onboardingActions.createSession}' end)=any(a.action_intent_ids)
       and (case when ae.representation='RECOVERY_V1' then '${onboardingActions.readEffectiveAccess}' else '${onboardingActions.createSession}' end)=any(ae.action_intent_ids)
       and openpc.assignment_role_permits(a.participant_id,a.role_id,
         case when ae.representation='RECOVERY_V1' then '${onboardingActions.readEffectiveAccess}' else '${onboardingActions.createSession}' end)
       and openpc.administration_resource_permits(a.resource_ids,
         case when ae.representation='RECOVERY_V1' then $3::text else $1::text end,
         case when ae.representation='RECOVERY_V1' then '${onboardingActions.readEffectiveAccess}' else '${onboardingActions.createSession}' end,$1::text::uuid,$3::text::uuid,$4::uuid,a.authority_envelope_id)
       and openpc.administration_resource_permits(ae.resource_ids,
         case when ae.representation='RECOVERY_V1' then $3::text else $1::text end,
         case when ae.representation='RECOVERY_V1' then '${onboardingActions.readEffectiveAccess}' else '${onboardingActions.createSession}' end,$1::text::uuid,$3::text::uuid,$4::uuid,ae.authority_envelope_id)
     where privacy.participant_id=$1::text::uuid and privacy.privacy_domain_id=$2::text::uuid and privacy.state='ACTIVE'
     order by a.assignment_id limit $5`,
    [
      input.participantId,
      input.privacyDomainId,
      input.principalId,
      input.sessionId,
      maxSessionEntryPaths + 1,
    ],
  );
  if (candidates.rows.length > maxSessionEntryPaths)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  let workbenchAccess: boolean | undefined;
  for (const candidate of candidates.rows) {
    try {
      await verifyCurrentInitialParticipantAuthority(client, verifier, {
        participantId: input.participantId,
        principalId: input.principalId,
        envelopeId: candidate.authority_envelope_id,
        assignmentId: candidate.assignment_id,
      });
    } catch (error) {
      if (
        !(error instanceof IdentityKernelError) ||
        error.code !== onboardingErrors.invalidAuthentication
      )
        throw error;
      continue;
    }
    await authorizePath?.(candidate);
    if (candidate.representation !== 'RECOVERY_V1') {
      workbenchAccess ??= await hasParticipantWorkbenchAccess(client, verifier, input);
      if (!workbenchAccess) continue;
    }
    return candidate;
  }
  throw new IdentityKernelError(onboardingErrors.invalidSession);
}

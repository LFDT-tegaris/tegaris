import type { PoolClient } from 'pg';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { currentPlatformEnvelopeSql } from '../db/current-platform-envelope.js';
import { IdentityKernelError } from './identity-errors.js';
import type { InitialParticipantGrantVerifier } from './initial-participant-authority-verifier.js';
import { verifyCurrentInitialParticipantAuthority } from './initial-participant-authority-verifier.js';
import { initialParticipantAdministrationScope } from './initial-participant-authority.js';
import { localParticipantSessionPolicy } from './participant-session-policy.js';
import { verifyCurrentInitialPlatformGrant } from './platform-initial-grant-verifier.js';
import { platformProvisioningResourceScope } from './platform-provisioning-scope.js';
import { hasParticipantWorkbenchAccess } from './participant-workbench-access.js';

const maxLoginAuthorityPaths = 64;

/** OIDC proves identity; a context is offered only for a complete current signed path. */
export async function eligibleOidcLoginContext(
  client: PoolClient,
  verifier: InitialParticipantGrantVerifier,
  input: {
    participantId: string;
    principalId: string;
    operationId: string;
  },
): Promise<{ displayName: string; kind: 'PLATFORM' | 'PARTICIPANT' } | undefined> {
  const candidates = await client.query<{
    display_name: string;
    principal_kind: 'USER' | 'PLATFORM_OPERATOR';
    privacy_domain_id: string;
    assignment_id: string;
    envelope_id: string;
  }>(
    `select participant.display_name,principal.kind::text principal_kind,privacy.privacy_domain_id,
       assignment.assignment_id,envelope.authority_envelope_id envelope_id
     from control.participant participant
     join control.principal principal on principal.participant_id=participant.participant_id
      and principal.principal_id=$2 and principal.state='ACTIVE' and principal.kind in ('USER','PLATFORM_OPERATOR')
     join control.privacy_domain privacy on privacy.participant_id=participant.participant_id and privacy.state='ACTIVE'
     join control.assignment assignment on assignment.participant_id=participant.participant_id
      and assignment.principal_id=principal.principal_id and assignment.state='ACTIVE'
      and assignment.authority_group_id is null and assignment.valid_during @> clock_timestamp()
      and privacy.privacy_domain_id::text=any(assignment.privacy_domain_ids)
      and $3=any(assignment.action_intent_ids)
      and openpc.assignment_role_permits(assignment.participant_id,assignment.role_id,$3)
     join control.authority_envelope envelope on envelope.participant_id=assignment.participant_id
      and envelope.authority_envelope_id=assignment.authority_envelope_id and envelope.state='ACTIVE'
      and envelope.principal_id=principal.principal_id and envelope.authority_epoch=participant.authority_epoch
      and envelope.delegation_epoch=assignment.delegation_epoch and envelope.valid_from<=clock_timestamp()
      and (envelope.valid_until is null or envelope.valid_until>clock_timestamp())
      and privacy.privacy_domain_id::text=any(envelope.privacy_domain_ids) and $3=any(envelope.action_intent_ids)
      and ${currentPlatformEnvelopeSql('envelope', false, true)}
     where participant.participant_id=$1 and participant.state='ACTIVE'
      and (case when principal.kind='USER' then $4 else $5 end)=any(assignment.resource_ids)
      and (case when principal.kind='USER' then $4 else $5 end)=any(envelope.resource_ids)
     order by privacy.privacy_domain_id,assignment.assignment_id limit $6`,
    [
      input.participantId,
      input.principalId,
      onboardingActions.createSession,
      initialParticipantAdministrationScope(input.participantId),
      platformProvisioningResourceScope,
      maxLoginAuthorityPaths + 1,
    ],
  );
  if (candidates.rows.length > maxLoginAuthorityPaths)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const policy = localParticipantSessionPolicy();
  if (!policy) throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  for (const candidate of candidates.rows) {
    await client.query(
      `select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true),openpc.assert_request_context(true)`,
      [
        input.participantId,
        candidate.privacy_domain_id,
        input.operationId,
        onboardingActions.createSession,
      ],
    );
    try {
      if (candidate.principal_kind === 'USER') {
        await verifyCurrentInitialParticipantAuthority(client, verifier, {
          participantId: input.participantId,
          principalId: input.principalId,
          envelopeId: candidate.envelope_id,
          assignmentId: candidate.assignment_id,
        });
      } else {
        const platform = await verifyCurrentInitialPlatformGrant(client, {
          participantId: input.participantId,
          principalId: input.principalId,
          envelopeId: candidate.envelope_id,
          assignmentId: candidate.assignment_id,
          trustKeyFile: process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE,
        });
        if (!platform) throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
      }
    } catch (error) {
      if (
        error instanceof IdentityKernelError &&
        error.code === onboardingErrors.invalidAuthentication
      )
        continue;
      throw error;
    }
    // A Platform root operator must be able to sign in using its separately
    // verified signed authority even when a managed Participant policy is unavailable.
    // This does not grant any business action; each owner still authorizes it.
    if (candidate.principal_kind === 'USER')
      await policy(client, input.participantId, candidate.envelope_id);
    if (
      candidate.principal_kind === 'USER' &&
      !(await hasParticipantWorkbenchAccess(client, verifier, {
        participantId: input.participantId,
        privacyDomainId: candidate.privacy_domain_id,
        principalId: input.principalId,
      }))
    )
      continue;
    return {
      displayName: candidate.display_name,
      kind: candidate.principal_kind === 'USER' ? 'PARTICIPANT' : 'PLATFORM',
    };
  }
  return undefined;
}

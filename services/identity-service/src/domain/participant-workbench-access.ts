import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { participantAdministrationPermissions } from '../../../../packages/security-kernel/src/participant-administration-permissions.js';
import { currentPlatformEnvelopeSql } from '../db/current-platform-envelope.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  evaluateFoundationPolicy,
  type FoundationPolicyRequest,
} from './foundation-policy-decision.js';
import { readActiveFoundationPolicy } from './foundation-policy-store.js';
import {
  verifyCurrentInitialParticipantAuthority,
  type InitialParticipantGrantVerifier,
} from './initial-participant-authority-verifier.js';
import { initialParticipantAdministrationScope } from './initial-participant-authority.js';
import { participantRolePermitsPolicyRequest } from './scoped-participant-permission.js';
import { requireScopedPolicyModule } from './scoped-policy-module.js';

/** Only explicitly supported control-plane actions qualify; session and runtime actions do not. */
export const participantWorkbenchActions: readonly string[] = [
  ...new Set(participantAdministrationPermissions.map((permission) => permission.actionIntentId)),
];

const maximumAuthorityPaths = 64;

/** This checks possible workbench eligibility, not authorization for a specific operation. */
export async function hasParticipantWorkbenchAccess(
  client: PoolClient,
  verifier: InitialParticipantGrantVerifier,
  input: { participantId: string; privacyDomainId: string; principalId: string },
): Promise<boolean> {
  const trustKeyFile = process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE;
  if (process.env.OPENPC_LOCAL_RUNTIME !== '1' || !trustKeyFile)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const rows = await client.query<{
    assignment_id: string;
    envelope_id: string;
    action_id: string;
  }>(
    `select assignment.assignment_id,envelope.authority_envelope_id envelope_id,action.action_id
     from control.assignment assignment
     join control.authority_envelope envelope on envelope.participant_id=assignment.participant_id
       and envelope.authority_envelope_id=assignment.authority_envelope_id
     join control.participant participant on participant.participant_id=assignment.participant_id and participant.state='ACTIVE'
     join control.principal principal on principal.participant_id=assignment.participant_id
       and principal.principal_id=assignment.principal_id and principal.state='ACTIVE' and principal.kind='USER'
     cross join lateral unnest(assignment.action_intent_ids) action(action_id)
     where assignment.participant_id=$1 and assignment.principal_id=$2 and assignment.state='ACTIVE'
       and assignment.authority_group_id is null and assignment.valid_during @> clock_timestamp()
       and $3::text=any(assignment.privacy_domain_ids) and $4::text=any(assignment.resource_ids)
       and assignment.role_id is not null and action.action_id=any($5::text[])
       and openpc.assignment_role_permits(assignment.participant_id,assignment.role_id,action.action_id)
       and envelope.state='ACTIVE' and envelope.principal_id=principal.principal_id
       and envelope.authority_epoch=participant.authority_epoch and envelope.delegation_epoch=assignment.delegation_epoch
       and envelope.valid_from<=clock_timestamp() and (envelope.valid_until is null or envelope.valid_until>clock_timestamp())
       and $3::text=any(envelope.privacy_domain_ids) and $4::text=any(envelope.resource_ids)
       and action.action_id=any(envelope.action_intent_ids) and ${currentPlatformEnvelopeSql('envelope', false, true)}
     order by assignment.assignment_id,action.action_id limit $6`,
    [
      input.participantId,
      input.principalId,
      input.privacyDomainId,
      initialParticipantAdministrationScope(input.participantId),
      participantWorkbenchActions,
      maximumAuthorityPaths + 1,
    ],
  );
  if (rows.rows.length > maximumAuthorityPaths)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  for (const row of rows.rows) {
    try {
      await verifyCurrentInitialParticipantAuthority(client, verifier, {
        participantId: input.participantId,
        principalId: input.principalId,
        envelopeId: row.envelope_id,
        assignmentId: row.assignment_id,
      });
    } catch (error) {
      if (
        error instanceof IdentityKernelError &&
        error.code === onboardingErrors.invalidAuthentication
      )
        continue;
      throw error;
    }
    const policy = await readActiveFoundationPolicy(client, {
      participantId: input.participantId,
      envelopeId: row.envelope_id,
      trustKeyFile,
    }).catch(() => {
      throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
    });
    const candidates: FoundationPolicyRequest[] = [];
    for (const [catalogOperationId, actionIntentId] of policy.policy.mutations) {
      if (
        actionIntentId === row.action_id &&
        participantAdministrationPermissions.some(
          (permission) => permission.catalogOperationId === catalogOperationId,
        )
      )
        candidates.push({ kind: 'MUTATION', actionIntentId, catalogOperationId });
    }
    for (const candidate of candidates) {
      const decision = evaluateFoundationPolicy(policy.policy, candidate, Date.now());
      if (decision.decision === 'UNAVAILABLE')
        throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
      if (
        decision.decision === 'ALLOW' &&
        (await participantRolePermitsPolicyRequest(
          client,
          {
            participantId: input.participantId,
            principalId: input.principalId,
            assignmentId: row.assignment_id,
            authorityEnvelopeId: row.envelope_id,
          },
          candidate,
        ))
      ) {
        if (candidate.kind === 'MUTATION') {
          try {
            await requireScopedPolicyModule(
              client,
              input.participantId,
              input.privacyDomainId,
              candidate.catalogOperationId,
            );
          } catch (error) {
            if (
              error instanceof IdentityKernelError &&
              error.code === onboardingErrors.unavailableAuthority
            )
              continue;
            throw error;
          }
        }
        return true;
      }
    }
  }
  return false;
}

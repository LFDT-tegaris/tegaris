import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { fenceBoundAuthorities, type BoundAuthority } from '../db/authority-fence.js';
import { participantPolicyAuthoritySelectionSql } from '../db/policy-authority-selection.js';
import type { PolicyAuthorizationContext } from './policy-authorization.js';
import type { InvitationRoleSnapshot } from '../contracts/invitation-operations.js';
import { IdentityKernelError } from './identity-errors.js';
import { resolveParticipantAdministrationPermissions } from '../../../../packages/security-kernel/src/participant-administration-permissions.js';
import { evaluateFoundationPolicy } from './foundation-policy-decision.js';
import { readActiveFoundationPolicy } from './foundation-policy-store.js';
import {
  verifyCurrentInitialParticipantAuthority,
  type InitialParticipantGrantVerifier,
} from './initial-participant-authority-verifier.js';
import { participantRolePermitsPolicyRequest } from './scoped-participant-permission.js';
import { requireScopedPolicyModule } from './scoped-policy-module.js';
import {
  initialParticipantAdministrationRiskClasses,
  initialParticipantAdministrationScope,
} from './initial-participant-authority.js';

/** Each selected operation must fit a separately verified, current direct maker path. */
export async function assertRoleGrantBounds(
  client: PoolClient,
  participantId: string,
  maker: BoundAuthority,
  role: InvitationRoleSnapshot,
  verifier: InitialParticipantGrantVerifier,
): Promise<readonly BoundAuthority[]> {
  let exactPermissionsVerified = false;
  let verifiedAuthorities: readonly BoundAuthority[] = [];
  if (role.permissionOperationIds) {
    const permissions = resolveParticipantAdministrationPermissions(role.permissionOperationIds);
    const trustKeyFile =
      process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE ??
      process.env.PARTICIPANT_INITIAL_PLATFORM_TRUST_KEY_FILE;
    if (!permissions || !trustKeyFile)
      throw new IdentityKernelError(onboardingErrors.invalidAssignment);
    await verifyCurrentInitialParticipantAuthority(client, verifier, {
      participantId,
      principalId: maker.principalId,
      envelopeId: maker.authorityEnvelopeId,
      assignmentId: maker.assignmentId,
    });
    const current = await readActiveFoundationPolicy(client, {
      participantId,
      envelopeId: maker.authorityEnvelopeId,
      trustKeyFile,
    });
    const selectedAuthorities: BoundAuthority[] = [];
    for (const permission of permissions) {
      await requireScopedPolicyModule(
        client,
        participantId,
        role.privacyDomainId,
        permission.catalogOperationId,
      );
      const request = {
        kind: 'MUTATION' as const,
        actionIntentId: permission.actionIntentId,
        catalogOperationId: permission.catalogOperationId,
      };
      if (evaluateFoundationPolicy(current.policy, request, Date.now()).decision !== 'ALLOW')
        throw new IdentityKernelError(onboardingErrors.invalidAssignment);
      const candidates = await client.query<PolicyAuthorizationContext>(
        participantPolicyAuthoritySelectionSql,
        [
          participantId,
          role.privacyDomainId,
          permission.actionIntentId,
          role.roleId,
          maker.principalId,
          maker.sessionId,
          false,
          false,
          false,
          null,
          null,
        ],
      );
      if (candidates.rows.length > 64)
        throw new IdentityKernelError(onboardingErrors.invalidAssignment);
      let selected: PolicyAuthorizationContext | undefined;
      for (const candidate of candidates.rows) {
        if (
          candidate.participantEpoch !== maker.participantEpoch ||
          candidate.principalEpoch !== maker.principalEpoch ||
          !candidate.authorityValidUntil ||
          candidate.authorityValidUntil.getTime() < Date.parse(role.validUntil)
        )
          continue;
        try {
          await verifyCurrentInitialParticipantAuthority(client, verifier, {
            participantId,
            principalId: maker.principalId,
            envelopeId: candidate.authorityEnvelopeId,
            assignmentId: candidate.assignmentId,
          });
          if (await participantRolePermitsPolicyRequest(client, candidate, request)) {
            selected = candidate;
            break;
          }
        } catch (error) {
          if (!(error instanceof IdentityKernelError)) throw error;
        }
      }
      if (!selected) throw new IdentityKernelError(onboardingErrors.invalidAssignment);
      selectedAuthorities.push({
        principalId: selected.principalId,
        sessionId: selected.sessionId,
        sessionEpoch: selected.sessionEpoch,
        participantEpoch: selected.participantEpoch,
        principalEpoch: selected.principalEpoch,
        assignmentId: selected.assignmentId,
        assignmentRowVersion: selected.assignmentRowVersion,
        authorityEnvelopeId: selected.authorityEnvelopeId,
        authorityEpoch: selected.authorityEpoch,
        delegationEpoch: selected.delegationEpoch,
        privacyDomainId: role.privacyDomainId,
        actionIntentId: permission.actionIntentId,
        catalogOperationId: permission.catalogOperationId,
        resourceId: role.roleId,
      });
    }
    await fenceBoundAuthorities(client, participantId, selectedAuthorities);
    verifiedAuthorities = selectedAuthorities;
    exactPermissionsVerified = true;
  }
  const result = await client.query(
    `select 1 from control.assignment a
     join control.authority_envelope e on e.participant_id=a.participant_id
       and e.authority_envelope_id=a.authority_envelope_id
     join control.authority_role r on r.participant_id=a.participant_id and r.role_id=a.role_id
     where a.participant_id=$1 and a.principal_id=$2 and a.assignment_id=$3
       and a.row_version=$4 and a.authority_envelope_id=$5 and a.state='ACTIVE'
       and e.state='ACTIVE' and e.authority_epoch=$6 and r.state='ACTIVE'
       and (e.principal_id=$2 or (e.representation='TYPED_V1' and e.principal_id is null))
       and ($12::boolean or (a.action_intent_ids @> $7::text[] and e.action_intent_ids @> $7::text[]
       and r.action_intent_ids @> $7::text[]))
       and $8::text=any(a.privacy_domain_ids) and $8::text=any(e.privacy_domain_ids)
       and $9::text=any(a.resource_ids) and $9::text=any(e.resource_ids)
       and a.risk_classes @> $10::text[] and e.risk_classes @> $10::text[]
       and a.maker_checker_required and e.maker_checker_required
       and a.step_up_required and e.step_up_required
       and a.valid_during @> tstzrange(clock_timestamp(),$11::timestamptz,'[)')
       and e.valid_from<=clock_timestamp() and e.valid_until >= $11::timestamptz`,
    [
      participantId,
      maker.principalId,
      maker.assignmentId,
      maker.assignmentRowVersion,
      maker.authorityEnvelopeId,
      maker.authorityEpoch,
      role.actionIntentIds,
      role.privacyDomainId,
      initialParticipantAdministrationScope(participantId),
      initialParticipantAdministrationRiskClasses,
      role.validUntil,
      exactPermissionsVerified,
    ],
  );
  if (result.rowCount !== 1) throw new IdentityKernelError(onboardingErrors.invalidAssignment);
  return verifiedAuthorities;
}

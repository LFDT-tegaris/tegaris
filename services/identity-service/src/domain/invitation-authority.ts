import type { PoolClient } from 'pg';
import {
  captureDurableAuthorities,
  fenceDurableAuthorities,
  type BoundAuthority,
  type DurableAuthority,
  type MutationAuthorityContext,
} from '../db/authority-fence.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  invitationAction,
  invitationCandidateSchema,
  invitationOperationIds,
} from '../contracts/invitation-operations.js';
import { requireInvitationRoleSnapshot } from './participant-role-snapshot.js';
import {
  participantAdministrationPermissions,
  resolveParticipantAdministrationPermissions,
} from '../../../../packages/security-kernel/src/participant-administration-permissions.js';
import { evaluateFoundationPolicy } from './foundation-policy-decision.js';
import { readActiveFoundationPolicy } from './foundation-policy-store.js';
import { participantRolePermitsPolicyRequest } from './scoped-participant-permission.js';
import { requireScopedPolicyModule } from './scoped-policy-module.js';
import {
  onboardingActions,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import {
  verifyCurrentInitialParticipantAuthority,
  type InitialParticipantGrantVerifier,
} from './initial-participant-authority-verifier.js';

interface Signer {
  readonly principalId: string;
  readonly credentialId: string;
  readonly credentialEpoch: string;
}

const maximumRoleInvitationAuthorities = 4 + participantAdministrationPermissions.length;

async function verifyInitialGrants(
  client: PoolClient,
  participantId: string,
  verifier: InitialParticipantGrantVerifier,
  grants: readonly {
    principalId: string;
    authorityEnvelopeId: string;
    assignmentId: string;
  }[],
) {
  for (const grant of grants) {
    await verifyCurrentInitialParticipantAuthority(client, verifier, {
      participantId,
      principalId: grant.principalId,
      envelopeId: grant.authorityEnvelopeId,
      assignmentId: grant.assignmentId,
    });
  }
}

export interface InvitationAuthority {
  readonly version: 1 | 2 | 3;
  readonly operationId: string;
  readonly approvalRequestId: string;
  readonly candidateDigest: string;
  readonly authorities: readonly DurableAuthority[];
  readonly signers: readonly [Signer, Signer];
}

async function signer(
  client: PoolClient,
  participantId: string,
  principalId: string,
  credentialId: string | undefined,
): Promise<Signer> {
  if (!credentialId) throw new IdentityKernelError('PC-IDENTITY-1005');
  const selected = await client.query<{ credential_epoch: string }>(
    `select credential_epoch::text from control.credential
      where participant_id=$1 and principal_id=$2 and credential_id=$3 and state='ACTIVE' and kind='WEBAUTHN'
        and valid_from<=clock_timestamp() and (valid_until is null or valid_until>clock_timestamp())`,
    [participantId, principalId, credentialId],
  );
  if (selected.rowCount !== 1) throw new IdentityKernelError('PC-IDENTITY-1005');
  return {
    principalId,
    credentialId,
    credentialEpoch: selected.rows[0]!.credential_epoch,
  };
}

/** Sessions authorize issuance. The captured exact grant paths authorize later redemption. */
export async function captureInvitationAuthority(
  client: PoolClient,
  participantId: string,
  input: MutationAuthorityContext & {
    readonly roleAuthority?: BoundAuthority;
    readonly roleGrantAuthorities?: readonly BoundAuthority[];
    readonly operationId: string;
    readonly approvalRequestId: string;
    readonly candidateDigest: string;
  },
  verifier: InitialParticipantGrantVerifier,
): Promise<InvitationAuthority> {
  const checker = input.approvalAuthorities[1];
  if (
    input.approvalAuthorities.length !== 2 ||
    !checker ||
    checker.principalId === input.makerAuthority.principalId ||
    input.approvalAuthorities[0]!.principalId !== input.makerAuthority.principalId
  )
    throw new IdentityKernelError('PC-IDENTITY-1005');
  const additionalRoleAuthorities: BoundAuthority[] = [];
  for (const entry of input.roleGrantAuthorities ?? []) {
    if (entry.assignmentId === input.makerAuthority.assignmentId) continue;
    const selected = await client.query<{
      bootstrap_mandate_id: string | null;
      action_intent_ids: string[];
    }>(
      `select bootstrap_mandate_id,action_intent_ids from control.assignment
       where participant_id=$1 and assignment_id=$2 and principal_id=$3 and state='ACTIVE'`,
      [participantId, entry.assignmentId, entry.principalId],
    );
    const grant = selected.rows[0];
    if (selected.rowCount !== 1 || !grant) throw new IdentityKernelError('PC-IDENTITY-1005');
    additionalRoleAuthorities.push(
      grant.bootstrap_mandate_id && !grant.action_intent_ids.includes(entry.actionIntentId)
        ? {
            ...entry,
            actionIntentId: onboardingActions.createMember,
            catalogOperationId: onboardingOperations.createInvitation,
          }
        : entry,
    );
  }
  const authorities = [
    input.makerAuthority,
    ...input.approvalAuthorities,
    ...(input.roleAuthority ? [input.roleAuthority] : []),
    ...additionalRoleAuthorities,
  ];
  await verifyInitialGrants(client, participantId, verifier, authorities);
  return {
    version: input.roleGrantAuthorities ? 3 : input.roleAuthority ? 1 : 2,
    operationId: input.operationId,
    approvalRequestId: input.approvalRequestId,
    candidateDigest: input.candidateDigest,
    authorities: await captureDurableAuthorities(client, participantId, authorities, true),
    signers: [
      await signer(
        client,
        participantId,
        input.makerAuthority.principalId,
        input.makerSignerCredentialId,
      ),
      await signer(client, participantId, checker.principalId, input.checkerSignerCredentialId),
    ],
  };
}

/** Historical tokens without issuance provenance fail closed and need governed renewal. */
export async function fenceInvitationAuthority(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  operationId: string,
  value: InvitationAuthority | null,
  verifier: InitialParticipantGrantVerifier,
): Promise<ReturnType<typeof requireInvitationRoleSnapshot> | undefined> {
  if (
    !value ||
    (value.version !== 1 && value.version !== 2 && value.version !== 3) ||
    value.operationId !== operationId ||
    (value.version === 3
      ? value.authorities.length < 4 || value.authorities.length > maximumRoleInvitationAuthorities
      : value.authorities.length !== (value.version === 1 ? 4 : 3)) ||
    value.signers.length !== 2 ||
    value.signers[0].principalId === value.signers[1].principalId ||
    value.authorities.some((entry) => entry.grant.privacyDomainId !== privacyDomainId)
  )
    throw new IdentityKernelError('PC-IDENTITY-1005');
  const grants = value.authorities.map((entry) => entry.grant);
  await verifyInitialGrants(client, participantId, verifier, grants);
  await fenceDurableAuthorities(
    client,
    participantId,
    value.authorities,
    {
      participant: [{ id: participantId, write: true }],
      credential: value.signers.map((entry) => ({ id: entry.credentialId })),
    },
    [],
    true,
  );
  await verifyInitialGrants(client, participantId, verifier, grants);
  for (const expected of value.signers) {
    const current = await signer(
      client,
      participantId,
      expected.principalId,
      expected.credentialId,
    );
    if (current.credentialEpoch !== expected.credentialEpoch)
      throw new IdentityKernelError('PC-IDENTITY-1005');
  }
  // Expiry of consumed staging approval and browser sessions is intentionally irrelevant.
  const committed = await client.query<{ candidate_document: unknown }>(
    `select candidate.candidate_document from control.mutation_candidate candidate
      join control.approval_request approval on approval.participant_id=candidate.participant_id
        and approval.privacy_domain_id=candidate.privacy_domain_id and approval.subject_id=candidate.mutation_candidate_id
        and approval.subject_digest=candidate.candidate_digest
      join control.mutation_evidence evidence on evidence.participant_id=candidate.participant_id
        and evidence.privacy_domain_id=candidate.privacy_domain_id and evidence.operation_id=candidate.consumed_operation_id
        and evidence.candidate_digest=candidate.candidate_digest and evidence.approval_request_id=approval.approval_request_id
      join control.approval_decision_record decision on decision.participant_id=approval.participant_id
        and decision.privacy_domain_id=approval.privacy_domain_id and decision.approval_request_id=approval.approval_request_id
        and decision.decision='APPROVE' and decision.candidate_digest=candidate.candidate_digest
        and decision.approver_principal_id=$7 and decision.signer_credential_id=$8
      where candidate.participant_id=$1 and candidate.privacy_domain_id=$2 and candidate.consumed_operation_id=$3
        and candidate.candidate_digest=$4 and candidate.state='CONSUMED' and approval.approval_request_id=$5
        and approval.state='APPROVED' and approval.subject_type='CONFIGURATION_CANDIDATE'
        and approval.maker_principal_id=$6 and candidate.maker_principal_id=$6
        and evidence.principal_id=$6 and evidence.checker_principal_id=$7 and $6<>$7
        and candidate.catalog_operation_id in ('ID-OP-INVITATION-CREATE','ID-OP-INVITATION-RESEND')`,
    [
      participantId,
      privacyDomainId,
      operationId,
      Buffer.from(value.candidateDigest.slice(7), 'hex'),
      value.approvalRequestId,
      value.signers[0].principalId,
      value.signers[1].principalId,
      value.signers[1].credentialId,
    ],
  );
  if (committed.rowCount !== 1) throw new IdentityKernelError('PC-IDENTITY-1005');
  const candidate = invitationCandidateSchema.parse(committed.rows[0]!.candidate_document);
  if (value.version === 1) return requireInvitationRoleSnapshot(candidate);
  if (value.version === 3) {
    const role = requireInvitationRoleSnapshot(candidate);
    const permissions =
      role.permissionOperationIds &&
      resolveParticipantAdministrationPermissions(role.permissionOperationIds);
    const trustKeyFile = process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE;
    const maker = value.authorities[0]?.grant;
    if (!permissions || !trustKeyFile || !maker) throw new IdentityKernelError('PC-IDENTITY-1005');
    const policy = await readActiveFoundationPolicy(client, {
      participantId,
      envelopeId: maker.authorityEnvelopeId,
      trustKeyFile,
    });
    const invitationRequest = {
      kind: 'MUTATION' as const,
      actionIntentId: invitationAction(candidate),
      catalogOperationId: invitationOperationIds[candidate.change.mutation],
    };
    if (
      evaluateFoundationPolicy(policy.policy, invitationRequest, Date.now()).decision !== 'ALLOW' ||
      !(await participantRolePermitsPolicyRequest(
        client,
        {
          participantId,
          principalId: maker.principalId,
          assignmentId: maker.assignmentId,
          authorityEnvelopeId: maker.authorityEnvelopeId,
        },
        invitationRequest,
      ))
    )
      throw new IdentityKernelError('PC-IDENTITY-1005');
    for (const permission of permissions) {
      await requireScopedPolicyModule(
        client,
        participantId,
        privacyDomainId,
        permission.catalogOperationId,
      );
      const request = {
        kind: 'MUTATION' as const,
        actionIntentId: permission.actionIntentId,
        catalogOperationId: permission.catalogOperationId,
      };
      if (evaluateFoundationPolicy(policy.policy, request, Date.now()).decision !== 'ALLOW')
        throw new IdentityKernelError('PC-IDENTITY-1005');
      const paths = [maker, ...value.authorities.slice(4).map((entry) => entry.grant)];
      let permitted = false;
      for (const path of paths) {
        if (
          path.principalId === maker.principalId &&
          (await participantRolePermitsPolicyRequest(
            client,
            {
              participantId,
              principalId: path.principalId,
              assignmentId: path.assignmentId,
              authorityEnvelopeId: path.authorityEnvelopeId,
            },
            request,
          ))
        ) {
          permitted = true;
          break;
        }
      }
      if (!permitted) throw new IdentityKernelError('PC-IDENTITY-1005');
    }
    return role;
  }
  if (
    candidate.roleSnapshot ||
    (candidate.change.mutation === 'CREATE' && candidate.change.intendedRoleId)
  )
    throw new IdentityKernelError('PC-IDENTITY-1005');
  return undefined;
}

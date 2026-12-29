import type { Pool, PoolClient } from 'pg';
import {
  onboardingActions,
  onboardingErrors,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { assignmentCreateCandidate } from '../../../participant-service/src/contracts/assignment.js';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import type { SignParticipantRoleAssignmentRequest } from '../contracts/participant-role-assignment-rpc.js';
import { approvalAuthorityDependencies } from '../db/approval-authority-fence.js';
import { fenceBoundAuthorities, type BoundAuthority } from '../db/authority-fence.js';
import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import { initialMutationCandidateLifetimeMs } from '../db/mutation-candidate-store.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { IdentityKernel, IdentityKernelError } from './identity-kernel.js';
import type { IdentityRuntimeCryptoAdapter } from './identity-runtime-crypto.js';
import { authorizeLocalConfigurationMutation } from './local-configuration-authorization.js';
import { localOperationId } from './local-operation-id.js';
import type { createParticipantRoleAssignmentCrypto } from './participant-role-assignment-crypto.js';
import { prepareParticipantRoleAssignmentAuthority } from './participant-role-assignment-preparation.js';
import { projectParticipantRoleAssignment } from './participant-role-assignment-projection.js';
import { verifyGovernedMutationProof } from './governed-mutation-proof.js';

type CandidateRow = {
  document: unknown;
  expected_revision: string;
  idempotency_key: string;
  created_at: Date;
};

async function approvedCandidate(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    principalId: string;
    assignmentId: string;
    candidateDigest: string;
    approvalRequestId: string;
  },
): Promise<CandidateRow> {
  const result = await client.query<CandidateRow>(
    `select candidate.candidate_document document,candidate.expected_revision::text,
       candidate.idempotency_key,candidate.created_at
     from control.mutation_candidate candidate
     join control.approval_request approval on approval.participant_id=candidate.participant_id
      and approval.privacy_domain_id=candidate.privacy_domain_id and approval.subject_id=candidate.mutation_candidate_id
      and approval.subject_digest=candidate.candidate_digest and approval.subject_version=candidate.expected_revision
      and approval.maker_principal_id=candidate.maker_principal_id and approval.state='APPROVED'
      and approval.subject_type='CONFIGURATION_CANDIDATE' and approval.expires_at>clock_timestamp()
     where candidate.participant_id=$1 and candidate.privacy_domain_id=$2 and candidate.maker_principal_id=$3
      and candidate.resource_id=$4 and candidate.candidate_digest=$5 and approval.approval_request_id=$6
      and candidate.action_intent_id=$7 and candidate.catalog_operation_id=$8
      and candidate.state='APPROVED' and candidate.expires_at>clock_timestamp()
      and ${currentMutationCandidateSql('candidate')}`,
    [
      input.participantId,
      input.privacyDomainId,
      input.principalId,
      input.assignmentId,
      Buffer.from(input.candidateDigest.slice(7), 'hex'),
      input.approvalRequestId,
      onboardingActions.createMember,
      onboardingOperations.createAssignment,
    ],
  );
  if (result.rowCount !== 1 || !result.rows[0])
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  return result.rows[0];
}

/** Signing creates no grant; a separately fenced Participant transaction commits it. */
export async function signApprovedParticipantRoleAssignment(
  pool: Pool,
  kernel: IdentityKernel,
  identityRuntimeCrypto: IdentityRuntimeCryptoAdapter,
  roleCrypto: ReturnType<typeof createParticipantRoleAssignmentCrypto>,
  input: SignParticipantRoleAssignmentRequest,
) {
  const session = await kernel.sessionSnapshot(input.sessionToken);
  if (session.contextMode !== 'PARTICIPANT' || session.privacyDomainId !== input.privacyDomainId)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const scope = {
    participantId: session.participantId,
    privacyDomainId: input.privacyDomainId,
    principalId: session.principalId,
    assignmentId: input.assignmentId,
    candidateDigest: input.candidateDigest,
    approvalRequestId: input.approvalRequestId,
  };
  const transaction = {
    participantId: session.participantId,
    privacyDomainId: input.privacyDomainId,
    actionIntentId: onboardingActions.createMember,
  };
  const initial = await runScopedTransaction(pool, transaction, localOperationId, (client) =>
    approvedCandidate(client, scope),
  );
  const proof = await authorizeLocalConfigurationMutation(
    pool,
    kernel,
    {
      sessionToken: input.sessionToken,
      privacyDomainId: input.privacyDomainId,
      actionIntentId: onboardingActions.createMember,
      catalogOperationId: onboardingOperations.createAssignment,
      resourceId: input.assignmentId,
      candidateDigest: input.candidateDigest,
      expectedRevision: initial.expected_revision,
      idempotencyKey: initial.idempotency_key,
    },
    identityRuntimeCrypto,
  );
  if (
    proof.evidenceKind !== 'USER_WEBAUTHN' ||
    proof.approvalRequestId !== input.approvalRequestId ||
    proof.sessionId !== session.sessionId ||
    proof.principalId !== session.principalId ||
    proof.participantId !== session.participantId ||
    !proof.checkerPrincipalId ||
    proof.checkerPrincipalId === session.principalId ||
    !proof.mfaChallengeId ||
    proof.webauthnSessionId !== session.sessionId ||
    !proof.webauthnSignerCredentialId ||
    !proof.webauthnEvidenceCbor ||
    !proof.webauthnCoseSign1
  )
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const maker: BoundAuthority = {
    principalId: proof.principalId,
    sessionId: proof.sessionId,
    sessionEpoch: proof.sessionEpoch,
    participantEpoch: proof.participantEpoch,
    principalEpoch: proof.principalEpoch,
    assignmentId: proof.assignmentId,
    assignmentRowVersion: proof.assignmentEpoch,
    authorityEnvelopeId: proof.authorityEnvelopeId,
    authorityEpoch: proof.authorityEpoch,
    delegationEpoch: proof.delegationEpoch,
    privacyDomainId: input.privacyDomainId,
    actionIntentId: onboardingActions.createMember,
    catalogOperationId: onboardingOperations.createAssignment,
    resourceId: input.assignmentId,
  };
  const parsed = assignmentCreateCandidate.safeParse(initial.document);
  if (
    !parsed.success ||
    !parsed.data.roleId?.startsWith('urn:openpc:role:') ||
    canonicalAuthorizationDigest(initial.document) !== input.candidateDigest
  )
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const candidate = parsed.data;
  const roleId = candidate.roleId!.slice('urn:openpc:role:'.length);
  return runScopedTransaction(pool, transaction, localOperationId, async (client) => {
    const dependencies = await approvalAuthorityDependencies(
      client,
      scope,
      input.approvalRequestId,
      true,
    );
    const checker = dependencies.authorities[1];
    if (!checker || checker.principalId !== proof.checkerPrincipalId)
      throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
    await fenceBoundAuthorities(
      client,
      session.participantId,
      [
        maker,
        ...dependencies.authorities,
        {
          ...checker,
          actionIntentId: onboardingActions.createMember,
          catalogOperationId: onboardingOperations.createAssignment,
          resourceId: input.assignmentId,
        },
      ],
      {
        principal: [{ id: candidate.principalId }],
        authority_role: [{ id: roleId }],
        credential: [
          { id: proof.signerCredentialId },
          { id: proof.webauthnSignerCredentialId! },
          ...(dependencies.rows.credential ?? []),
        ],
      },
    );
    const current = await approvedCandidate(client, scope);
    if (
      canonicalAuthorizationDigest(current.document) !== input.candidateDigest ||
      current.idempotency_key !== initial.idempotency_key ||
      current.expected_revision !== initial.expected_revision
    )
      throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
    await approvalAuthorityDependencies(client, scope, input.approvalRequestId, true);
    await verifyGovernedMutationProof(client, identityRuntimeCrypto, {
      participantId: session.participantId,
      privacyDomainId: input.privacyDomainId,
      principalId: session.principalId,
      sessionId: session.sessionId,
      actionIntentId: onboardingActions.createMember,
      approvalRequestId: input.approvalRequestId,
      candidateDigest: input.candidateDigest,
      proof: {
        checkerPrincipalId: proof.checkerPrincipalId!,
        signerCredentialId: proof.signerCredentialId,
        mfaChallengeId: proof.mfaChallengeId!,
        webauthnSignerCredentialId: proof.webauthnSignerCredentialId!,
        webauthnEvidenceCbor: proof.webauthnEvidenceCbor!,
        webauthnCoseSign1: proof.webauthnCoseSign1!,
        evidenceCbor: proof.evidenceCbor,
        coseSign1: proof.coseSign1,
      },
    });
    const validFromMs = Date.parse(candidate.validFrom);
    if (
      !Number.isFinite(validFromMs) ||
      validFromMs > current.created_at.getTime() ||
      validFromMs < current.created_at.getTime() - initialMutationCandidateLifetimeMs()
    )
      throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
    const prepared = await prepareParticipantRoleAssignmentAuthority(client, kernel, {
      participantId: session.participantId,
      privacyDomainId: input.privacyDomainId,
      principalId: candidate.principalId,
      roleId,
      envelopeId: candidate.authorityEnvelopeId,
      assignmentId: input.assignmentId,
      validFromMs,
      maker,
    });
    if (
      canonicalAuthorizationDigest(
        projectParticipantRoleAssignment(prepared.artifact, prepared.scopeDigest),
      ) !== input.candidateDigest
    )
      throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
    return prepared.version === 2
      ? roleCrypto.signV2(prepared.artifact)
      : roleCrypto.sign(prepared.artifact);
  });
}

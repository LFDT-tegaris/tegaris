import type { PoolClient } from 'pg';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { approvalAuthorityDependencies } from '../db/approval-authority-fence.js';
import { fenceBoundAuthorities, type BoundAuthority } from '../db/authority-fence.js';
import { lockLiveStepUpRecord } from '../db/live-step-up.js';
import { fenceMutationIntent } from '../db/mutation-candidate-fence.js';
import { lockApprovedFoundationPolicyCandidate } from './foundation-policy-approved-candidate.js';
import { assertFoundationPolicySuccessor } from './foundation-policy-successor.js';
import { verifyGovernedMutationProof } from './governed-mutation-proof.js';
import { IdentityKernelError } from './identity-errors.js';
import type { IdentityRuntimeCryptoAdapter } from './identity-runtime-crypto.js';
import type { StoredFoundationPolicy } from './foundation-policy-store.js';
import type { authorizeLocalConfigurationMutation } from './local-configuration-authorization.js';

type MutationProof = Awaited<ReturnType<typeof authorizeLocalConfigurationMutation>>;

/** Fence and revalidate both operators and their exact evidence inside the update transaction. */
export async function verifyFoundationPolicyApproval(
  client: PoolClient,
  verifier: IdentityRuntimeCryptoAdapter,
  input: {
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly operationId: string;
    readonly sessionId: string;
    readonly approvalRequestId: string;
    readonly candidateDigest: string;
    readonly idempotencyKey: string;
    readonly current: StoredFoundationPolicy;
    readonly proof: MutationProof;
  },
) {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  const proof = input.proof;
  if (
    proof.evidenceKind !== 'USER_WEBAUTHN' ||
    proof.participantId !== input.participantId ||
    proof.privacyDomainId !== input.privacyDomainId ||
    proof.sessionId !== input.sessionId ||
    proof.approvalRequestId !== input.approvalRequestId ||
    !proof.checkerPrincipalId ||
    proof.checkerPrincipalId === proof.principalId ||
    !proof.mfaChallengeId ||
    proof.webauthnSessionId !== input.sessionId ||
    !proof.webauthnSignerCredentialId ||
    !proof.webauthnEvidenceCbor ||
    !proof.webauthnCoseSign1
  )
    throw denied();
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
    actionIntentId: foundationPolicyAdministration.updateAction,
    catalogOperationId: foundationPolicyAdministration.updateOperation,
    resourceId: input.current.policyId,
  };
  const scope = { participantId: input.participantId, privacyDomainId: input.privacyDomainId };
  const approval = await approvalAuthorityDependencies(
    client,
    scope,
    input.approvalRequestId,
    true,
  );
  const checker = approval.authorities[1];
  if (!checker || checker.principalId !== proof.checkerPrincipalId) throw denied();
  await fenceBoundAuthorities(
    client,
    input.participantId,
    [
      maker,
      ...approval.authorities,
      {
        ...checker,
        actionIntentId: maker.actionIntentId,
        catalogOperationId: maker.catalogOperationId,
        resourceId: maker.resourceId,
      },
    ],
    {
      credential: [
        { id: proof.signerCredentialId },
        { id: proof.webauthnSignerCredentialId },
        ...(approval.rows.credential ?? []),
      ],
    },
  );
  await fenceMutationIntent(client, {
    ...scope,
    principalId: maker.principalId,
    actionIntentId: maker.actionIntentId,
    catalogOperationId: foundationPolicyAdministration.updateOperation,
    idempotencyKey: input.idempotencyKey,
  });
  const selected = await lockApprovedFoundationPolicyCandidate(client, {
    ...scope,
    makerPrincipalId: maker.principalId,
    policyId: input.current.policyId,
    candidateDigest: input.candidateDigest,
    approvalRequestId: input.approvalRequestId,
  });
  if (
    selected.expectedRevision !== String(input.current.policy.revision) ||
    selected.idempotencyKey !== input.idempotencyKey
  )
    throw denied();
  await assertFoundationPolicySuccessor(
    client,
    input.current.policy,
    selected.candidate,
    Date.now(),
  );
  await approvalAuthorityDependencies(client, scope, input.approvalRequestId, true);
  await verifyGovernedMutationProof(client, verifier, {
    ...scope,
    principalId: maker.principalId,
    sessionId: input.sessionId,
    actionIntentId: maker.actionIntentId,
    approvalRequestId: input.approvalRequestId,
    candidateDigest: input.candidateDigest,
    proof: {
      checkerPrincipalId: proof.checkerPrincipalId,
      signerCredentialId: proof.signerCredentialId,
      mfaChallengeId: proof.mfaChallengeId,
      webauthnSignerCredentialId: proof.webauthnSignerCredentialId,
      webauthnEvidenceCbor: proof.webauthnEvidenceCbor,
      webauthnCoseSign1: proof.webauthnCoseSign1,
      evidenceCbor: proof.evidenceCbor,
      coseSign1: proof.coseSign1,
    },
  });
  const stepUpBinding = {
    ...scope,
    principalId: maker.principalId,
    sessionId: input.sessionId,
    participantEpoch: maker.participantEpoch,
    principalEpoch: maker.principalEpoch,
    actionIntentId: maker.actionIntentId,
    resourceDigest: Buffer.from(input.candidateDigest.slice(7), 'hex'),
    operationId: input.operationId,
  };
  const stepUp = await lockLiveStepUpRecord(client, stepUpBinding);
  if (
    stepUp.mfaChallengeId !== proof.mfaChallengeId ||
    stepUp.signerCredentialId !== proof.webauthnSignerCredentialId
  )
    throw denied();
  return { ...selected, maker, checker, stepUp, stepUpBinding };
}

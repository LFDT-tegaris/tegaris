import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { verifyStoredStepUpEvidence } from '../db/verified-step-up-evidence.js';
import { IdentityKernelError } from './identity-errors.js';
import type { IdentityRuntimeCryptoAdapter } from './identity-runtime-crypto.js';
import { selectConfigurationStepUp } from './local-configuration-step-up.js';

interface IssuanceProof {
  checkerPrincipalId: string;
  signerCredentialId: string;
  mfaChallengeId: string;
  webauthnSignerCredentialId: string;
  webauthnEvidenceCbor: Buffer;
  webauthnCoseSign1: Buffer;
  evidenceCbor: Buffer;
  coseSign1: Buffer;
}

/** Both assertions are rechecked while their current credential fences are held. */
export async function verifyGovernedMutationProof(
  client: PoolClient,
  verifier: IdentityRuntimeCryptoAdapter,
  input: {
    participantId: string;
    privacyDomainId: string;
    principalId: string;
    sessionId: string;
    actionIntentId: string;
    approvalRequestId: string;
    candidateDigest: string;
    proof: IssuanceProof;
  },
): Promise<void> {
  const denied = () => new IdentityKernelError(onboardingErrors.unavailableAuthority);
  const candidateDigest = Buffer.from(input.candidateDigest.slice(7), 'hex');
  const proof = input.proof;
  const stepUp = await selectConfigurationStepUp(client, {
    participantId: input.participantId,
    privacyDomainId: input.privacyDomainId,
    principalId: input.principalId,
    sessionId: input.sessionId,
    actionIntentId: input.actionIntentId,
    candidateDigest,
    consumedOperationId: null,
  });
  if (
    stepUp.mfaChallengeId !== proof.mfaChallengeId ||
    stepUp.webauthnSignerCredentialId !== proof.webauthnSignerCredentialId ||
    !stepUp.webauthnEvidenceCbor.equals(proof.webauthnEvidenceCbor) ||
    !stepUp.webauthnCoseSign1.equals(proof.webauthnCoseSign1)
  )
    throw denied();
  const keys = await client.query<{
    credential_id: string;
    public_key_spki_der: Buffer;
    public_key_digest: Buffer;
  }>(
    `select credential_id,public_key_spki_der,public_key_digest from control.credential
     where participant_id=$1 and credential_id=any($2::uuid[]) and kind='WEBAUTHN' and state='ACTIVE'
      and valid_from<=clock_timestamp() and (valid_until is null or valid_until>clock_timestamp())`,
    [input.participantId, [proof.signerCredentialId, proof.webauthnSignerCredentialId]],
  );
  const checkerKey = keys.rows.find((key) => key.credential_id === proof.signerCredentialId);
  const makerKey = keys.rows.find((key) => key.credential_id === proof.webauthnSignerCredentialId);
  if (
    !checkerKey ||
    !makerKey ||
    !keys.rows.every((key) =>
      createHash('sha256').update(key.public_key_spki_der).digest().equals(key.public_key_digest),
    ) ||
    !(await verifyStoredStepUpEvidence(
      client,
      {
        participantId: input.participantId,
        privacyDomainId: input.privacyDomainId,
        principalId: proof.checkerPrincipalId,
        credentialId: proof.signerCredentialId,
        approvalRequestId: input.approvalRequestId,
        credentialPublicKey: checkerKey.public_key_spki_der,
        evidenceCbor: proof.evidenceCbor,
        coseSign1: proof.coseSign1,
      },
      verifier,
    )) ||
    !(await verifyStoredStepUpEvidence(
      client,
      {
        participantId: input.participantId,
        privacyDomainId: input.privacyDomainId,
        principalId: input.principalId,
        credentialId: proof.webauthnSignerCredentialId,
        mfaChallengeId: proof.mfaChallengeId,
        actionIntentId: input.actionIntentId,
        candidateDigest,
        credentialPublicKey: makerKey.public_key_spki_der,
        evidenceCbor: proof.webauthnEvidenceCbor,
        coseSign1: proof.webauthnCoseSign1,
      },
      verifier,
    ))
  )
    throw denied();
}

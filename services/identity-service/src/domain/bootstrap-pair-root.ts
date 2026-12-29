import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';

import {
  onboardingActions,
  onboardingErrors,
  onboardingOperations,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { evaluateFoundationPolicy } from './foundation-policy-decision.js';
import { readFoundationPolicyForBootstrap } from './foundation-policy-store.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  encodeParticipantAdministrationRoot,
  type ParticipantAdministrationRoot,
} from './participant-administration-root.js';
import type { BootstrapCustodyRow } from './bootstrap-invitation.js';
import type { ConfirmedAdministrator } from './bootstrap-pair-proofs.js';
import type { IdentityRuntimeEvidenceSigner } from './identity-kernel.js';

/** Materialize the exact reviewed grant ceiling only after both confirmations. */
export async function createBootstrapAdministrationRoot(
  client: PoolClient,
  custody: BootstrapCustodyRow,
  pair: readonly [ConfirmedAdministrator, ConfirmedAdministrator],
  signer: IdentityRuntimeEvidenceSigner,
  now: Date,
): Promise<void> {
  const denied = () => new IdentityKernelError(onboardingErrors.invalidAuthentication);
  const proposed = custody.candidate.administrationRoot;
  const source = custody.issuance_authority;
  const trustKeyFile = process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE;
  if (
    !proposed ||
    !source.platformContext ||
    !source.provisioningPolicyDigest ||
    !source.provisioningPolicyValidUntilMs ||
    !source.administratorClass ||
    !source.administrationModel ||
    !trustKeyFile ||
    !signer.signParticipantAdministrationRoot ||
    !signer.verifyParticipantAdministrationRoot
  )
    throw denied();
  const foundation = await readFoundationPolicyForBootstrap(
    client,
    source.platformContext.platformContextId,
    trustKeyFile,
  );
  if (
    proposed.foundationPolicyDigest !== `sha256:${foundation.digest.toString('hex')}` ||
    Date.parse(proposed.validUntil) !== source.provisioningPolicyValidUntilMs ||
    foundation.policy.validUntilMs !== source.provisioningPolicyValidUntilMs ||
    evaluateFoundationPolicy(
      foundation.policy,
      {
        kind: 'MUTATION',
        actionIntentId: onboardingActions.activateParticipant,
        catalogOperationId: onboardingOperations.acceptInitialAdministrator,
      },
      now.getTime(),
    ).decision !== 'ALLOW'
  )
    throw denied();
  const value: ParticipantAdministrationRoot = {
    rootId: proposed.envelopeId,
    participantId: custody.participant_id,
    privacyDomainId: custody.candidate.privacyDomainId,
    mandateId: custody.mandate_id,
    candidateDigest: `sha256:${custody.candidate_digest.toString('hex')}`,
    foundationPolicyDigest: proposed.foundationPolicyDigest,
    provisioningPolicyDigest: source.provisioningPolicyDigest,
    administratorClass: source.administratorClass,
    administrationModel: source.administrationModel,
    platformContextId: source.platformContext.platformContextId,
    platformAuthorityEpoch: source.platformContext.platformAuthorityEpoch,
    confirmationDigests: [pair[0].confirmationDigest, pair[1].confirmationDigest],
    actionIntentIds: custody.candidate.actionIntentIds,
    validFromMs: now.getTime(),
    validUntilMs: source.provisioningPolicyValidUntilMs,
  };
  const bytes = encodeParticipantAdministrationRoot(value);
  const signed = await signer.signParticipantAdministrationRoot(value);
  if (
    !signed.evidenceCbor.equals(bytes) ||
    !signed.evidenceDigest.equals(createHash('sha256').update(bytes).digest()) ||
    !(await signer.verifyParticipantAdministrationRoot(value, signed.coseSign1))
  )
    throw denied();
  await client.query(
    `insert into control.participant_administration_root
     (participant_id,mandate_id,root_id,privacy_domain_id,document,semantic_cbor,semantic_digest,cose_sign1)
     values($1,$2,$3,$4,$5,$6,$7,$8)`,
    [
      value.participantId,
      value.mandateId,
      value.rootId,
      value.privacyDomainId,
      value,
      bytes,
      signed.evidenceDigest,
      signed.coseSign1,
    ],
  );
}

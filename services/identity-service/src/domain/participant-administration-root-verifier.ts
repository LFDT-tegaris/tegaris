import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { PoolClient } from 'pg';

import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { firstAdministratorProposal } from '../../../participant-service/src/contracts/first-administrator.js';
import { readFoundationPolicyAtIssuance } from './foundation-policy-store.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  encodeParticipantAdministrationRoot,
  participantAdministrationRootSchema,
  type ParticipantAdministrationRoot,
} from './participant-administration-root.js';
import type { BootstrapIssuanceAuthority } from './bootstrap-authority.js';

/** Verify the stored root and its exact approved, Participant-scoped provenance. */
export async function assertParticipantAdministrationRoot(
  client: PoolClient,
  verifier: {
    verifyParticipantAdministrationRoot(
      value: ParticipantAdministrationRoot,
      signature: Buffer,
    ): Promise<boolean>;
  },
  input: { participantId: string; mandateId: string; confirmations: readonly string[] },
): Promise<ParticipantAdministrationRoot> {
  const denied = () => new IdentityKernelError(onboardingErrors.invalidAuthentication);
  const rows = await client.query<{
    document: unknown;
    semantic_cbor: Buffer;
    semantic_digest: Buffer;
    cose_sign1: Buffer;
    candidate: unknown;
    candidate_digest: Buffer;
    issuance_authority: BootstrapIssuanceAuthority;
  }>(
    `select root.document,root.semantic_cbor,root.semantic_digest,root.cose_sign1,
      custody.candidate,custody.candidate_digest,custody.issuance_authority
     from control.participant_administration_root root join control.participant_bootstrap_custody custody
      on custody.participant_id=root.participant_id and custody.mandate_id=root.mandate_id
     where root.participant_id=$1 and root.mandate_id=$2 and custody.state='ACCEPTED'`,
    [input.participantId, input.mandateId],
  );
  if (rows.rowCount !== 1 || !rows.rows[0]) throw denied();
  const row = rows.rows[0];
  const root = participantAdministrationRootSchema.parse(row.document);
  const proposal = firstAdministratorProposal.parse(row.candidate);
  const source = row.issuance_authority;
  const trustKeyFile =
    process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE ??
    process.env.PARTICIPANT_INITIAL_PLATFORM_TRUST_KEY_FILE ??
    process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE ??
    process.env.CONTROL_API_INITIAL_PLATFORM_TRUST_KEY_FILE;
  if (!proposal.administrationRoot || !source.platformContext || !trustKeyFile) throw denied();
  const foundation = await readFoundationPolicyAtIssuance(client, {
    platformContextId: source.platformContext.platformContextId,
    digest: root.foundationPolicyDigest,
    issuedAtMs: root.validFromMs,
    trustKeyFile,
  });
  const encoded = encodeParticipantAdministrationRoot(root);
  if (
    root.participantId !== input.participantId ||
    root.mandateId !== input.mandateId ||
    root.rootId !== proposal.administrationRoot.envelopeId ||
    root.privacyDomainId !== proposal.privacyDomainId ||
    root.candidateDigest !== `sha256:${row.candidate_digest.toString('hex')}` ||
    root.foundationPolicyDigest !== proposal.administrationRoot.foundationPolicyDigest ||
    root.foundationPolicyDigest !== `sha256:${foundation.digest.toString('hex')}` ||
    root.provisioningPolicyDigest !== source.provisioningPolicyDigest ||
    root.administratorClass !== source.administratorClass ||
    root.administrationModel !== source.administrationModel ||
    root.platformContextId !== source.platformContext.platformContextId ||
    root.platformAuthorityEpoch !== source.platformContext.platformAuthorityEpoch ||
    root.validUntilMs !== source.provisioningPolicyValidUntilMs ||
    root.validUntilMs !== Date.parse(proposal.administrationRoot.validUntil) ||
    root.validUntilMs !== foundation.policy.validUntilMs ||
    root.validFromMs > Date.now() ||
    root.validUntilMs <= Date.now() ||
    !isDeepStrictEqual(root.actionIntentIds, proposal.actionIntentIds) ||
    !isDeepStrictEqual(root.confirmationDigests, input.confirmations) ||
    !row.semantic_cbor.equals(encoded) ||
    !row.semantic_digest.equals(createHash('sha256').update(encoded).digest()) ||
    !(await verifier.verifyParticipantAdministrationRoot(root, row.cose_sign1))
  )
    throw denied();
  return root;
}

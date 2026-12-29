import type { PoolClient } from 'pg';
import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { foundationPolicySchema } from './foundation-policy.js';
import { assertFoundationPolicySuccessor } from './foundation-policy-successor.js';
import type { StoredFoundationPolicy } from './foundation-policy-store.js';
import type {
  PolicyAuthorizationContext,
  PolicyAuthorizationRequest,
} from './policy-authorization.js';
import { IdentityKernelError } from './identity-errors.js';

/** A Platform actor may prepare only an exact, registered successor of the current policy. */
export async function assertFoundationPolicyUpdateRequest(
  client: PoolClient,
  input: PolicyAuthorizationRequest,
  authority: PolicyAuthorizationContext,
  current: StoredFoundationPolicy & { readonly activatedAt: Date },
): Promise<void> {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  if (
    input.actionIntentId !== foundationPolicyAdministration.updateAction ||
    input.catalogOperationId !== foundationPolicyAdministration.updateOperation ||
    input.resourceId !== current.policyId ||
    Boolean(input.proposedMutation) === Boolean(input.stagedMutation)
  )
    throw denied();
  let document: unknown;
  if (input.proposedMutation) {
    if (input.proposedMutation.expectedRevision !== String(current.policy.revision)) throw denied();
    document = input.proposedMutation.candidate;
  } else {
    const staged = input.stagedMutation!;
    if (
      staged.expectedRevision !== String(current.policy.revision) ||
      !/^sha256:[0-9a-f]{64}$/u.test(staged.candidateDigest)
    )
      throw denied();
    const selected = await client.query<{ candidate_document: unknown }>(
      `select candidate.candidate_document from control.mutation_candidate candidate
       where candidate.participant_id=$1 and candidate.privacy_domain_id=$2
        and candidate.maker_principal_id=$3 and candidate.action_intent_id=$4
        and candidate.catalog_operation_id=$5 and candidate.resource_id=$6
        and candidate.candidate_digest=$7 and candidate.expected_revision=$8
        and candidate.created_at >= $9 and candidate.maker_assignment_id=$10
        and candidate.maker_assignment_row_version=$11 and candidate.maker_authority_envelope_id=$12
        and candidate.maker_authority_epoch=$13 and candidate.expires_at>clock_timestamp()
        and candidate.state in ('PROPOSED','APPROVAL_REQUESTED','APPROVED')
        and ${currentMutationCandidateSql('candidate')}`,
      [
        authority.participantId,
        input.privacyDomainId,
        authority.principalId,
        input.actionIntentId,
        input.catalogOperationId,
        input.resourceId,
        Buffer.from(staged.candidateDigest.slice(7), 'hex'),
        staged.expectedRevision,
        current.activatedAt,
        authority.assignmentId,
        authority.assignmentRowVersion,
        authority.authorityEnvelopeId,
        authority.authorityEpoch,
      ],
    );
    if (selected.rowCount !== 1) throw denied();
    document = selected.rows[0]!.candidate_document;
  }
  const parsed = foundationPolicySchema.safeParse(document);
  if (!parsed.success) throw denied();
  await assertFoundationPolicySuccessor(client, current.policy, parsed.data, Date.now());
}

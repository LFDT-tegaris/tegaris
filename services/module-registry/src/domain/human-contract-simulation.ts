import { normalizePrivateFor } from '../../../../packages/security-kernel/src/ptv-audience.js';
import type { PoolClient } from 'pg';
import type { HumanPolicyPredictionInput } from '../../../identity-service/src/domain/human-policy-prediction.js';
import type { AdmittedContractInput } from '../db/policy-inputs.js';
import { ContractError, policyErrors } from './errors.js';
import {
  resolveHumanSimulationAuthority,
  resolveHumanSimulationRecipient,
} from './human-simulation-authority.js';
import { type ContractSimulationRequest, type PolicySemanticDocument } from './policy-semantics.js';
import type { AdmittedVisibilityResource } from './visibility-policy.js';

/** Resolve prospective human callers and explicit viewers without a lease or
 * broadcast. The administrator who requests this remains separately authorized. */
export async function prepareHumanContractSimulation(
  client: PoolClient,
  input: {
    document: PolicySemanticDocument;
    admitted: readonly AdmittedContractInput[];
    visibilityInputs: readonly AdmittedVisibilityResource[];
    request: ContractSimulationRequest;
    evaluatedAtMs: number;
  },
) {
  const { document, request, evaluatedAtMs } = input;
  if (!request.humanIdentitySubjectId || !request.assignmentId || request.workloadId !== undefined)
    throw new ContractError(policyErrors.invalidSemantics, 'Unambiguous human assignment required');
  const authorityInput = {
    participantId: document.participantId,
    privacyDomainId: document.privacyDomainId,
    identitySubjectId: request.humanIdentitySubjectId,
    assignmentId: request.assignmentId,
    method: request.method,
    evaluatedAtMs,
  };
  const sender = await resolveHumanSimulationAuthority(client, authorityInput);
  const actor = {
    participantId: document.participantId,
    privacyDomainId: document.privacyDomainId,
    principalId: sender.principalId,
    humanIdentitySubjectId: request.humanIdentitySubjectId,
    assignmentId: sender.assignmentId,
    roles: [sender.roleId],
    authorityDigest: sender.authorityDigest,
  };
  const declared = normalizePrivateFor(request.privateFor ?? []);
  if (request.method !== 'eth_sendRawTransaction' && declared.length)
    throw new ContractError(
      policyErrors.invalidSemantics,
      'Recipient metadata requires a submission',
    );
  const recipients: Awaited<ReturnType<typeof resolveHumanSimulationRecipient>>[] = [];
  for (const subject of declared) {
    if (subject.kind !== 'HUMAN')
      throw new ContractError(
        policyErrors.invalidSemantics,
        'Workload simulation recipient support is not yet implemented',
      );
    if (subject.identitySubjectId === sender.identitySubjectId) continue;
    recipients.push(
      await resolveHumanSimulationRecipient(client, {
        participantId: document.participantId,
        privacyDomainId: document.privacyDomainId,
        identitySubjectId: subject.identitySubjectId,
        evaluatedAtMs,
      }),
    );
  }
  const recipientPredictions: readonly HumanPolicyPredictionInput[] = recipients.map(
    (r) => r.prediction.input,
  );
  return {
    actor,
    prediction: sender.prediction.input,
    recipientPredictions,
    async revalidate(now: number) {
      const current = await resolveHumanSimulationAuthority(client, {
        ...authorityInput,
        evaluatedAtMs: now,
      });
      const crossedTransition = (prediction: typeof sender.prediction) =>
        prediction.nextTransitionNs !== undefined &&
        BigInt(now) * 1_000_000n >= prediction.nextTransitionNs;
      if (
        now < evaluatedAtMs ||
        current.authorityDigest !== sender.authorityDigest ||
        current.roleId !== sender.roleId ||
        current.envelopeId !== sender.envelopeId ||
        crossedTransition(sender.prediction)
      )
        throw new ContractError(
          policyErrors.unavailableAuthority,
          'Simulation human authority changed',
        );
      for (const recipient of recipients) {
        const latest = await resolveHumanSimulationRecipient(client, {
          participantId: document.participantId,
          privacyDomainId: document.privacyDomainId,
          identitySubjectId: recipient.identitySubjectId,
          evaluatedAtMs: now,
        });
        if (
          latest.principalId !== recipient.principalId ||
          latest.prediction.input.sourceDigest !== recipient.prediction.input.sourceDigest ||
          crossedTransition(recipient.prediction)
        )
          throw new ContractError(
            policyErrors.unavailableAuthority,
            'Simulation recipient authority changed',
          );
      }
    },
  };
}

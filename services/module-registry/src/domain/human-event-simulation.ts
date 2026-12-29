import type { WithdrawalSimulationSource } from './event-withdrawal-simulation.js';
import type { PoolClient } from 'pg';
import { resolveHumanSimulationRecipient } from './human-simulation-authority.js';
import { ContractError, policyErrors } from './errors.js';
import type { PolicySemanticDocument, VisibilitySimulationRequest } from './policy-semantics.js';

/** Independent prospective reader. Native evaluation resolves scoped runtime
 * roles from this fenced Identity source; administrative maker roles never grant. */
export async function prepareHumanEventSimulation(
  client: PoolClient,
  input: {
    document: PolicySemanticDocument;
    request: VisibilitySimulationRequest;
    evaluatedAtMs: number;
    withdrawalSource?: WithdrawalSimulationSource;
  },
) {
  const { document, request, evaluatedAtMs } = input;
  const selected = (input.withdrawalSource?.document ?? document).visibilityPolicies?.find(
    (policy) => policy.policyId === request.visibilityPolicyId,
  );
  if (
    selected?.subject.kind !== 'ROLE' ||
    selected.selector.kind !== 'EVENT' ||
    !request.humanIdentitySubjectId ||
    !request.assignmentId ||
    !request.eventSample
  )
    throw new ContractError(
      policyErrors.invalidSemantics,
      'Exact event reader and sample required',
    );
  const sourceInput = {
    participantId: document.participantId,
    privacyDomainId: document.privacyDomainId,
    identitySubjectId: request.humanIdentitySubjectId,
    evaluatedAtMs,
  };
  const reader = await resolveHumanSimulationRecipient(client, sourceInput);
  return {
    actor: {
      participantId: document.participantId,
      privacyDomainId: document.privacyDomainId,
      principalId: reader.principalId,
      humanIdentitySubjectId: reader.identitySubjectId,
      assignmentId: request.assignmentId,
      roles: [],
      authorityDigest: reader.prediction.input.sourceDigest,
    },
    prediction: reader.prediction.input,
    recipientPredictions: [],
    async revalidate(now: number) {
      const current = await resolveHumanSimulationRecipient(client, {
        ...sourceInput,
        evaluatedAtMs: now,
      });
      if (
        now < evaluatedAtMs ||
        current.principalId !== reader.principalId ||
        current.prediction.input.sourceDigest !== reader.prediction.input.sourceDigest ||
        (reader.prediction.nextTransitionNs !== undefined &&
          BigInt(now) * 1_000_000n >= reader.prediction.nextTransitionNs)
      )
        throw new ContractError(
          policyErrors.unavailableAuthority,
          'Simulation event reader changed',
        );
    },
  };
}

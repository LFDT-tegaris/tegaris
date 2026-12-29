import type { PoolClient } from 'pg';
import { runtimeInvocationCapabilityIds } from '../../../../packages/security-kernel/src/runtime-invocation-capabilities.js';
import { readHumanPolicyPrediction } from '../../../identity-service/src/domain/human-policy-prediction.js';
import {
  readHumanSimulationAssignment,
  readHumanSimulationRecipient,
} from '../db/human-simulation-reads.js';
import { ContractError, policyErrors } from './errors.js';

export async function resolveHumanSimulationAuthority(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    identitySubjectId: string;
    assignmentId: string;
    method: 'eth_call' | 'eth_sendRawTransaction';
    evaluatedAtMs: number;
  },
) {
  const capability =
    input.method === 'eth_sendRawTransaction'
      ? runtimeInvocationCapabilityIds.signedTransactionSubmission
      : runtimeInvocationCapabilityIds.callResultDisclosure;
  const rows = await readHumanSimulationAssignment(client, { ...input, capability });
  if (rows.length !== 1)
    throw new ContractError(
      policyErrors.unavailableAuthority,
      'Simulation human assignment unavailable',
    );
  const row = rows[0]!;
  const prediction = await readHumanPolicyPrediction(
    client,
    input.participantId,
    input.privacyDomainId,
    input.identitySubjectId,
    input.evaluatedAtMs,
  );
  if (row.principalId !== prediction.principalId)
    throw new ContractError(policyErrors.unavailableAuthority, 'Simulation membership changed');
  return { ...row, authorityDigest: prediction.input.sourceDigest, prediction };
}

export async function resolveHumanSimulationRecipient(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    identitySubjectId: string;
    evaluatedAtMs: number;
  },
) {
  const rows = await readHumanSimulationRecipient(client, input);
  if (rows.length !== 1)
    throw new ContractError(
      policyErrors.unavailableAuthority,
      'Simulation recipient has no unique active human membership',
    );
  const row = rows[0]!;
  const prediction = await readHumanPolicyPrediction(
    client,
    input.participantId,
    input.privacyDomainId,
    row.identitySubjectId,
    input.evaluatedAtMs,
  );
  if (prediction.principalId !== row.principalId)
    throw new ContractError(
      policyErrors.unavailableAuthority,
      'Simulation recipient membership changed',
    );
  return { ...row, prediction };
}

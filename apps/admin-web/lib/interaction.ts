import { z } from 'zod';
export const interactionRecordKind = z.enum(['analysis', 'grant', 'settings']);
export type InteractionRecordKind = z.infer<typeof interactionRecordKind>;
export const interactionSubjectLabels = {
  ROLE: 'Role',
  USER: 'User',
  GROUP: 'Group',
  WORKLOAD: 'Workload',
  PARTICIPANT: 'Participant',
  ANY_AUTHENTICATED: 'Any authenticated caller',
} as const;
export function simulationMethodLabel(method: {
  canonicalSignature: string;
  contractMethodPolicyId: string;
  effect: 'READ' | 'WRITE';
}) {
  return `${method.canonicalSignature} · …${method.contractMethodPolicyId.slice(-6)} · ${method.effect === 'READ' ? 'Read' : 'Write'}`;
}

export const interactionSurfaces = [
  { value: 'ETH_CALL', label: 'Read call (eth_call)' },
  { value: 'ETH_ESTIMATE_GAS', label: 'Gas estimate (eth_estimateGas)' },
  { value: 'PREPARE_WRITE', label: 'Prepare write' },
  { value: 'RAW_SUBMISSION', label: 'Submit signed transaction' },
  { value: 'DEPLOYMENT_CONSTRUCTOR', label: 'Deployment constructor' },
  { value: 'RUNTIME_WRITE_TRACE', label: 'Runtime write trace' },
] as const;

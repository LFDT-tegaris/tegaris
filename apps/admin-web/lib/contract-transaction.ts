import { z } from 'zod';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { configurationMutationOperation } from '../../../packages/security-kernel/src/configuration-operations';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { abiCandidate } from './contract-abi-candidate';

export const contractRegistrationKind = z.enum([
  'contract-asset',
  'contract-abi',
  'contract-binding',
  'contract-method',
]);
export type ContractRegistrationKind = z.infer<typeof contractRegistrationKind>;

export const contractSnapshot = deploymentSnapshot.extend({
  kind: contractRegistrationKind,
  candidate: deploymentSnapshot.shape.candidate.extend({
    attemptId: z.uuid().optional(),
    attempt: z
      .string()
      .regex(/^[1-9][0-9]*$/u)
      .optional(),
    canRequestResume: z.boolean().optional(),
    predecessorApprovalRef: z.string().nullable().optional(),
    successorApprovalRef: z.string().nullable().optional(),
  }),
  reviewToken: z
    .string()
    .min(80)
    .max(6 * 1024 * 1024)
    .optional(),
});
export type ContractSnapshot = z.infer<typeof contractSnapshot>;

const operations = {
  'contract-asset': { label: 'Register logical contract', id: 'CFG-OP-CREATE-LOGICAL-CONTRACT' },
  'contract-abi': { label: 'Import ABI', id: 'CFG-OP-CREATE-ABI-ARTIFACT' },
  'contract-binding': { label: 'Register deployment', id: 'CFG-OP-CREATE-RUNTIME-BINDING' },
  'contract-method': { label: 'Configure method permissions', id: 'CFG-OP-CREATE-METHOD-POLICY' },
} as const;

export function contractRegistrationOperation(kind: ContractRegistrationKind) {
  return { ...configurationMutationOperation(operations[kind].id), label: operations[kind].label };
}

/** Match the existing Workbench's owner-defined action binding and disclosure. */
export async function contractRegistrationActionDigest(kind: ContractRegistrationKind) {
  const operation = contractRegistrationOperation(kind);
  const bytes = new TextEncoder().encode(
    [
      operation.actionIntentId,
      operation.resourceType,
      operation.operationClass,
      'HIGH',
      'true',
      'true',
      'true',
      'AUTHORIZED_ONLY',
      'AUTHORIZED_FULL',
      'RUNTIME_CONFIGURATION_MUTATION',
    ].join('\0'),
  );
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return `sha256:${Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

/** Compare the complete owner preview to the operator's exact inputs. */
export async function validateContractRegistrationPreview(
  kind: 'contract-asset' | 'contract-binding' | 'contract-abi' | 'contract-method',
  fields: Record<string, unknown>,
  reason: string,
  preview: {
    kind: ContractRegistrationKind;
    candidateDigest: string;
    candidate: Record<string, unknown>;
    redactedFields: unknown[];
    authority: 'NONE';
  },
) {
  const {
    actionIntentId,
    actionIntentDigest,
    reason: ownerReason,
    ...ownerFields
  } = preview.candidate;
  const expected =
    kind === 'contract-abi'
      ? await abiCandidate(
          fields,
          reason,
          contractRegistrationOperation(kind).actionIntentId,
          await contractRegistrationActionDigest(kind),
        )
      : null;
  const expectedFields =
    kind === 'contract-method' && typeof fields.canonicalSignature === 'string'
      ? {
          ...fields,
          selector: `0x${Array.from(keccak_256(new TextEncoder().encode(fields.canonicalSignature)).subarray(0, 4), (byte) => byte.toString(16).padStart(2, '0')).join('')}`,
        }
      : fields;
  return (
    preview.kind === kind &&
    preview.redactedFields.length === 0 &&
    actionIntentId === contractRegistrationOperation(kind).actionIntentId &&
    actionIntentDigest === (await contractRegistrationActionDigest(kind)) &&
    ownerReason === reason &&
    (kind === 'contract-abi'
      ? (await digestJson(preview.candidate)) === (await digestJson(expected))
      : (await digestJson(ownerFields)) === (await digestJson(expectedFields))) &&
    (await digestJson(preview.candidate)) === preview.candidateDigest
  );
}

/** Reject an unrelated or altered owner read before displaying or acting on it. */
export async function assertContractSnapshot(
  value: ContractSnapshot,
  actor: SimulationActor,
  approvalId: string,
) {
  const reference = `urn:openpc:resource:${approvalId}`;
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== reference ||
    value.candidate.approvalRequestId !== reference ||
    value.approval.actionIntentId !== contractRegistrationOperation(value.kind).actionIntentId ||
    value.candidate.actionIntentId !== value.approval.actionIntentId ||
    value.candidate.candidate.actionIntentId !== value.approval.actionIntentId ||
    value.candidate.candidate.actionIntentDigest !==
      (await contractRegistrationActionDigest(value.kind)) ||
    value.candidate.candidateDigest !== value.approval.candidateDigest ||
    value.candidate.redactedFields.length !== 0 ||
    (await digestJson(value.candidate.candidate)) !== value.candidate.candidateDigest ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Contract request changed');
  return value;
}

export async function readContractSnapshot(
  actor: SimulationActor,
  approvalId: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId })}`,
    { cache: 'no-store', signal },
  );
  const value = contractSnapshot.parse(response.ok ? await response.json() : undefined);
  await assertContractSnapshot(value, actor, approvalId);
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}

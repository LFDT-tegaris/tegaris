import { z } from 'zod';
import { configurationMutationForAction } from '../../../packages/security-kernel/src/configuration-operations';
import {
  createCiglAnalysisSchema,
  completeCiglAnalysisSchema,
  reviewCiglAnalysisSchema,
} from '../../../services/control-api/src/configuration/cigl/analysis-contract';
import {
  createCiglGrantSchema,
  changeCiglGrantSchema,
} from '../../../services/control-api/src/configuration/cigl/grant-contract';
import { createCiglSettingsSchema } from '../../../services/control-api/src/configuration/cigl/settings-contract';
import { activateCiglProfilesSchema } from '../../../services/control-api/src/configuration/cigl/activation-contract';
import { deploymentSnapshot, digestJson, redacted } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
const operations = {
  'cigl-analysis': {
    action: 'ACT-CIGL_ANALYSES_CREATE_RESOURCE-V1',
    evidence: 'CIGL_ANALYSIS_CREATE',
    schema: createCiglAnalysisSchema,
  },
  'cigl-observation': {
    action: 'ACT-CIGL_ANALYSES_UPDATE_RESOURCE-V1',
    evidence: 'CIGL_ANALYSIS_OBSERVE',
    schema: completeCiglAnalysisSchema,
  },
  'cigl-review': {
    action: 'ACT-CIGL_ANALYSES_REVIEW_RESOURCE-V1',
    evidence: 'CIGL_ANALYSIS_REVIEW',
    schema: reviewCiglAnalysisSchema,
  },
  'cigl-grant': {
    action: 'ACT-CIGL_GRANTS_CREATE_RESOURCE-V1',
    evidence: 'CIGL_GRANT_CREATE',
    schema: createCiglGrantSchema,
  },
  'cigl-grant-status': {
    action: 'ACT-CIGL_GRANTS_UPDATE_RESOURCE-V1',
    evidence: 'CIGL_GRANT_STATUS',
    schema: changeCiglGrantSchema,
  },
  'cigl-settings': {
    action: 'ACT-CIGL_SETTINGS_CREATE_RESOURCE-V1',
    evidence: 'CIGL_SETTINGS_PUBLICATION',
    schema: createCiglSettingsSchema,
  },
  'cigl-activation': {
    action: 'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1',
    evidence: 'CIGL_PROFILE_ACTIVATION',
    schema: activateCiglProfilesSchema,
  },
} as const;
export const interactionKind = z.enum([
  'cigl-analysis',
  'cigl-observation',
  'cigl-review',
  'cigl-grant',
  'cigl-grant-status',
  'cigl-settings',
  'cigl-activation',
]);
const snapshot = deploymentSnapshot.extend({ kind: interactionKind });
export type InteractionSnapshot = z.infer<typeof snapshot>;
export async function interactionActionDigest(kind: z.infer<typeof interactionKind>) {
  const selected = operations[kind],
    binding = configurationMutationForAction(selected.action);
  if (!binding) throw Error('Interaction action unavailable');
  const bytes = new TextEncoder().encode(
      [
        binding.actionIntentId,
        binding.resourceType,
        binding.operationClass,
        'HIGH',
        'true',
        'true',
        'true',
        'AUTHORIZED_ONLY',
        'REDACTED',
        selected.evidence,
      ].join('\0'),
    ),
    result = await crypto.subtle.digest('SHA-256', bytes);
  return `sha256:${Array.from(new Uint8Array(result), (x) => x.toString(16).padStart(2, '0')).join('')}`;
}
export async function validateInteractionSnapshot(
  actor: SimulationActor,
  id: string,
  raw: unknown,
  signal: AbortSignal,
) {
  const value = snapshot.parse(raw),
    expected = `urn:openpc:resource:${id}`,
    op = operations[value.kind],
    digest = await interactionActionDigest(value.kind),
    body = value.candidate.candidate;
  if (
    !sameSimulationActor(actor, value.actor) ||
    value.approval.approvalRequestId !== expected ||
    value.candidate.approvalRequestId !== expected ||
    value.approval.actionIntentId !== op.action ||
    value.candidate.actionIntentId !== op.action ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    body.actionIntentId !== op.action ||
    body.actionIntentDigest !== digest
  )
    throw Error('Interaction approval changed');
  if (value.candidate.redactedFields.length === 0) {
    const parsed = op.schema.parse(body);
    if ((await digestJson(parsed)) !== value.candidate.candidateDigest)
      throw Error('Interaction candidate changed');
  } else {
    const partial = completeCiglAnalysisSchema.omit({ signedReceipt: true }).safeParse(body),
      field = value.candidate.redactedFields[0];
    if (
      value.kind !== 'cigl-observation' ||
      value.candidate.redactedFields.length !== 1 ||
      field?.field !== 'signedReceipt' ||
      field.byteLength < 1 ||
      !partial.success
    )
      throw Error('Interaction disclosure changed');
  }
  if ('targetRef' in body && body.targetRef !== value.candidate.resourceRef)
    throw Error('Interaction target changed');
  if ('expectedRevision' in body && body.expectedRevision !== value.candidate.expectedRevision)
    throw Error('Interaction revision changed');
  if (
    value.operation &&
    (value.candidate.state !== 'CONSUMED' ||
      value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)
  )
    throw Error('Interaction operation changed');
  if (value.result && value.candidate.state !== 'CONSUMED')
    throw Error('Interaction result changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}

export async function readInteractionSnapshot(
  actor: SimulationActor,
  id: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  return validateInteractionSnapshot(
    actor,
    id,
    response.ok ? await response.json() : undefined,
    signal,
  );
}
export const interactionPreview = z.object({
  reviewToken: z
    .string()
    .min(80)
    .max(6 * 1024 * 1024),
  preview: z.object({
    kind: interactionKind,
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    candidate: z.record(z.string(), z.unknown()),
    redactedFields: z.array(redacted),
    authority: z.literal('NONE'),
  }),
});
export async function validateInteractionPreview(
  kind: z.infer<typeof interactionKind>,
  fields: Record<string, unknown>,
  reason: string,
  raw: unknown,
) {
  const value = interactionPreview.parse(raw),
    op = operations[kind],
    expectedAction = await interactionActionDigest(kind);
  if (
    value.preview.kind !== kind ||
    value.preview.candidate.actionIntentId !== op.action ||
    value.preview.candidate.actionIntentDigest !== expectedAction ||
    value.preview.candidate.reason !== reason
  )
    throw Error('Interaction preview changed');
  const complete = {
      ...value.preview.candidate,
      ...(kind === 'cigl-observation' ? { signedReceipt: fields.signedReceipt } : {}),
    },
    body = op.schema.parse(complete);
  if ((await digestJson(body)) !== value.preview.candidateDigest)
    throw Error('Interaction candidate changed');
  for (const [key, entry] of Object.entries(fields)) {
    if (
      !(key in body) ||
      (await digestJson((body as Record<string, unknown>)[key])) !== (await digestJson(entry))
    )
      throw Error('Interaction input changed');
  }
  if (kind === 'cigl-observation') {
    const receipt = fields.signedReceipt,
      field = value.preview.redactedFields[0];
    if (
      typeof receipt !== 'string' ||
      !/^0x(?:[0-9a-f]{2})+$/.test(receipt) ||
      value.preview.redactedFields.length !== 1 ||
      field?.field !== 'signedReceipt' ||
      'signedReceipt' in value.preview.candidate
    )
      throw Error('Signed receipt projection changed');
    const bytes = Uint8Array.from(receipt.slice(2).match(/../g) ?? [], (piece) =>
        Number.parseInt(piece, 16),
      ),
      hash = await crypto.subtle.digest('SHA-256', bytes),
      actual = `sha256:${Array.from(new Uint8Array(hash), (x) => x.toString(16).padStart(2, '0')).join('')}`;
    if (field.byteLength !== bytes.length || field.digest !== actual)
      throw Error('Signed receipt digest changed');
  } else if (value.preview.redactedFields.length !== 0)
    throw Error('Interaction disclosure changed');
  return value;
}

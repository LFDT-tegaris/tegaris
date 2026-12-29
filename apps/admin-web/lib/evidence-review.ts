import { z } from 'zod';
import { configurationMutationForAction } from '../../../packages/security-kernel/src/configuration-operations';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { evidenceExportSelectionView } from './evidence-export';
import {
  isProtectedProofKind,
  protectedObjectBinding,
  protectedProofSource,
} from './protected-proof';
import { factRetirementSummary, isFactRetirement } from './fact-retirement';
const entries = {
  'protected-proof-retention': [
    'ACT-PROTECTED_PROOFS_CREATE_RESOURCE-V1',
    'PROTECTED_PROOF_RETENTION',
  ],
  'protected-proof-access': [
    'ACT-PROTECTED_PROOF_ACCESS_CREATE_RESOURCE-V1',
    'PROTECTED_PROOF_ACCESS_REQUEST',
  ],
  'evidence-deletion-candidate': [
    'ACT-EVIDENCE_DELETIONS_ADMIT_STORE_BATCH-V1',
    'STORE_RETIREMENT_ADMISSION',
  ],
  'evidence-deletion-fact': [
    'ACT-EVIDENCE_DELETIONS_ADMIT_STORE_BATCH-V1',
    'STORE_RETIREMENT_ADMISSION',
  ],
  'evidence-deletion-search': [
    'ACT-EVIDENCE_DELETIONS_CREATE_PROJECTION_BATCH-V1',
    'PROJECTION_DELETION',
  ],
  'evidence-deletion-normalized': [
    'ACT-EVIDENCE_DELETIONS_CREATE_PROJECTION_BATCH-V1',
    'PROJECTION_DELETION',
  ],
  'evidence-deletion-projection-continuation': [
    'ACT-EVIDENCE_DELETIONS_CREATE_PROJECTION_BATCH-V1',
    'PROJECTION_DELETION',
  ],
  'evidence-deletion-raw': ['ACT-EVIDENCE_DELETIONS_CREATE_RAW_BATCH-V1', 'RAW_PROOF_DELETION'],
  'evidence-deletion-raw-continuation': [
    'ACT-EVIDENCE_DELETIONS_CREATE_RAW_BATCH-V1',
    'RAW_PROOF_DELETION',
  ],
  'evidence-deletion-batch': ['ACT-EVIDENCE_DELETIONS_CREATE_BATCH-V1', 'EVIDENCE_LOCAL_DELETION'],
  'evidence-deletion-continuation': [
    'ACT-EVIDENCE_DELETIONS_CREATE_BATCH-V1',
    'EVIDENCE_LOCAL_DELETION',
  ],
  'evidence-deletion-runtime': [
    'ACT-EVIDENCE_DELETIONS_CREATE_RUNTIME_BATCH-V1',
    'RUNTIME_ARTIFACT_DELETION',
  ],
  'evidence-deletion': ['ACT-EVIDENCE_DELETIONS_CREATE_RESOURCE-V1', 'EVIDENCE_LOCAL_DELETION'],
  'retention-policy': ['ACT-RETENTION_POLICIES_CREATE_RESOURCE-V1', 'RETENTION_POLICY_ACTIVATION'],
  'retention-policy-retire': [
    'ACT-RETENTION_POLICIES_RETIRE_RESOURCE-V1',
    'RETENTION_POLICY_RETIREMENT',
  ],
  'evidence-participant-hold': [
    'ACT-EVIDENCE_HOLDS_CREATE_PARTICIPANT-V1',
    'EVIDENCE_HOLD_CREATION',
  ],
  'evidence-participant-hold-release': [
    'ACT-EVIDENCE_HOLDS_RELEASE_PARTICIPANT-V1',
    'EVIDENCE_HOLD_RELEASE',
  ],
  'evidence-hold': ['ACT-EVIDENCE_HOLDS_CREATE_RESOURCE-V1', 'EVIDENCE_HOLD_CREATION'],
  'evidence-hold-release': ['ACT-EVIDENCE_HOLDS_RELEASE_RESOURCE-V1', 'EVIDENCE_HOLD_RELEASE'],
  'evidence-export': ['ACT-EVIDENCE_EXPORT_RECORDS-V1', 'EXPORT_EVIDENCE_EXPORT'],
} as const;
export const evidenceReviewKind = z.enum([
  'protected-proof-retention',
  'protected-proof-access',
  'evidence-deletion-candidate',
  'evidence-deletion-fact',
  'evidence-deletion-search',
  'evidence-deletion-normalized',
  'evidence-deletion-projection-continuation',
  'evidence-deletion-raw',
  'evidence-deletion-raw-continuation',
  'evidence-deletion-batch',
  'evidence-deletion-continuation',
  'evidence-deletion-runtime',
  'evidence-deletion',
  'retention-policy',
  'retention-policy-retire',
  'evidence-participant-hold',
  'evidence-participant-hold-release',
  'evidence-hold',
  'evidence-hold-release',
  'evidence-export',
]);
const snapshot = deploymentSnapshot.extend({
  kind: evidenceReviewKind,
  evidenceSelection: evidenceExportSelectionView.optional(),
  factRetirement: factRetirementSummary.optional(),
});
export type EvidenceReviewSnapshot = z.infer<typeof snapshot>;
export async function evidenceActionDigest(kind: z.infer<typeof evidenceReviewKind>) {
  const [action, evidence] = entries[kind],
    binding = configurationMutationForAction(action);
  if (!binding) throw Error('Evidence action unavailable');
  const minimal = kind === 'evidence-export',
    bytes = new TextEncoder().encode(
      [
        binding.actionIntentId,
        binding.resourceType,
        binding.operationClass,
        'HIGH',
        'true',
        'true',
        'true',
        minimal ? 'AUTHORIZED_TYPE_ONLY' : 'AUTHORIZED_ONLY',
        minimal ? 'AUTHORIZED_MINIMAL' : 'REDACTED',
        evidence,
      ].join('\0'),
    ),
    result = await crypto.subtle.digest('SHA-256', bytes);
  return `sha256:${Array.from(new Uint8Array(result), (x) => x.toString(16).padStart(2, '0')).join('')}`;
}
export async function readEvidenceReview(actor: SimulationActor, id: string, signal: AbortSignal) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  const value = snapshot.parse(response.ok ? await response.json() : undefined),
    body = value.candidate.candidate,
    expected = `urn:openpc:resource:${id}`,
    [action] = entries[value.kind];
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== expected ||
    value.candidate.approvalRequestId !== expected ||
    value.approval.actionIntentId !== action ||
    value.candidate.actionIntentId !== action ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    body.actionIntentId !== action ||
    body.actionIntentDigest !== (await evidenceActionDigest(value.kind)) ||
    value.candidate.redactedFields.length !== 0 ||
    (await digestJson(body)) !== value.candidate.candidateDigest
  )
    throw Error('Evidence approval changed');
  if (
    'participantId' in body &&
    body.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Evidence participant changed');
  if ('selection' in body) {
    const selection = z
      .object({ participantId: z.string(), privacyDomainId: z.string() })
      .passthrough()
      .parse(body.selection);
    if (
      selection.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      selection.privacyDomainId !== actor.privacyDomainId
    )
      throw Error('Evidence selection scope changed');
  }
  if (
    value.kind.startsWith('evidence-deletion') &&
    value.kind !== 'evidence-deletion-fact' &&
    value.kind !== 'evidence-deletion-candidate'
  ) {
    const selection = z
      .object({ participantId: z.string(), privacyDomainId: z.string() })
      .passthrough()
      .parse(body.selection);
    if (
      selection.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      selection.privacyDomainId !== actor.privacyDomainId ||
      !z
        .string()
        .regex(/^sha256:[0-9a-f]{64}$/u)
        .safeParse(body.beforeDigest).success
    )
      throw Error('Deletion selection changed');
  }
  if (isFactRetirement(value.kind)) {
    const summary = value.factRetirement;
    if (
      !summary ||
      summary.class !==
        (value.kind === 'evidence-deletion-fact' ? 'ADMITTED_FACT' : 'CANDIDATE_PROJECTION') ||
      summary.hostDigest !== body.hostDigest ||
      summary.retentionPolicyId !== body.retentionPolicyId ||
      body.participantId !== `urn:openpc:participant:${actor.participantId}`
    )
      throw Error('Retirement source changed');
  }
  if (isProtectedProofKind(value.kind)) {
    if (body.participantId !== `urn:openpc:participant:${actor.participantId}`)
      throw Error('Protected proof scope changed');
    if (value.kind === 'protected-proof-retention') protectedProofSource.parse(body.source);
    else {
      protectedObjectBinding.parse(body.object);
      if (`urn:openpc:resource:${body.recipientPrincipalId}` !== value.approval.makerSubjectRef)
        throw Error('Protected proof recipient changed');
    }
  }
  if ('targetRef' in body && body.targetRef !== value.candidate.resourceRef)
    throw Error('Evidence target changed');
  if ('expectedRevision' in body && body.expectedRevision !== value.candidate.expectedRevision)
    throw Error('Evidence revision changed');
  if (
    value.kind === 'evidence-export' &&
    (!value.evidenceSelection || value.evidenceSelection.requestDigest !== body.inputDigest)
  )
    throw Error('Export selection changed');
  if (
    value.operation &&
    (value.candidate.state !== 'CONSUMED' ||
      value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)
  )
    throw Error('Evidence operation changed');
  if (value.result && value.candidate.state !== 'CONSUMED') throw Error('Evidence result changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
export const evidenceMakerKind = z.enum([
  'protected-proof-retention',
  'protected-proof-access',
  'evidence-deletion-fact',
  'evidence-deletion-candidate',
  'evidence-deletion-runtime',
  'evidence-deletion',
  'evidence-deletion-batch',
  'evidence-deletion-continuation',
  'evidence-deletion-raw',
  'evidence-deletion-raw-continuation',
  'evidence-deletion-search',
  'evidence-deletion-normalized',
  'evidence-deletion-projection-continuation',
  'evidence-export',
  'retention-policy',
  'retention-policy-retire',
  'evidence-hold',
  'evidence-hold-release',
  'evidence-participant-hold',
  'evidence-participant-hold-release',
]);
const preview = z.object({
  reviewToken: z
    .string()
    .min(80)
    .max(6 * 1024 * 1024),
  preview: z.object({
    kind: evidenceMakerKind,
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    candidate: z.record(z.string(), z.unknown()),
    redactedFields: z.array(z.unknown()).length(0),
    authority: z.literal('NONE'),
    factRetirement: factRetirementSummary.optional(),
  }),
});
export async function validateEvidencePreview(
  actor: SimulationActor,
  kind: z.infer<typeof evidenceMakerKind>,
  fields: Record<string, unknown>,
  reason: string,
  raw: unknown,
) {
  const value = preview.parse(raw),
    body = value.preview.candidate,
    [action] = entries[kind],
    expected = await evidenceActionDigest(kind);
  if (
    value.preview.kind !== kind ||
    body.actionIntentId !== action ||
    body.actionIntentDigest !== expected ||
    body.reason !== reason ||
    (await digestJson(body)) !== value.preview.candidateDigest
  )
    throw Error('Evidence candidate changed');
  if (
    kind.startsWith('evidence-deletion') &&
    body.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Evidence participant changed');
  if (
    ['retention-policy', 'evidence-hold', 'evidence-participant-hold'].includes(kind) &&
    body.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Evidence scope changed');
  if (kind === 'evidence-deletion-runtime') {
    const selection = z
      .object({
        participantId: z.string(),
        privacyDomainId: z.string(),
        retentionPolicyId: z.string(),
        priorCursor: z.object({ deletionJobId: z.string() }).passthrough().nullable(),
      })
      .passthrough()
      .parse(body.selection);
    if (
      selection.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      selection.privacyDomainId !== actor.privacyDomainId ||
      selection.retentionPolicyId !== fields.retentionPolicyId ||
      (selection.priorCursor?.deletionJobId ?? null) !== fields.previousDeletionJobId ||
      !z
        .string()
        .regex(/^sha256:[0-9a-f]{64}$/u)
        .safeParse(body.beforeDigest).success
    )
      throw Error('Runtime retirement selection changed');
  }
  if (isProtectedProofKind(kind)) {
    if (body.participantId !== `urn:openpc:participant:${actor.participantId}`)
      throw Error('Protected proof scope changed');
    if (kind === 'protected-proof-retention') {
      if (protectedProofSource.parse(body.source).evidenceId !== fields.evidenceId)
        throw Error('Protected source changed');
    } else {
      if (
        protectedObjectBinding.parse(body.object).objectRef !== fields.objectRef ||
        body.recipientPrincipalId !== actor.principalId
      )
        throw Error('Protected object changed');
    }
  }
  for (const [key, entry] of Object.entries(fields)) {
    if (kind === 'evidence-deletion-runtime') continue;
    if (isProtectedProofKind(kind) && (key === 'evidenceId' || key === 'objectRef')) continue;
    if (isFactRetirement(kind) && key === 'evidenceId') {
      if (value.preview.factRetirement?.evidenceId !== entry)
        throw Error('Retirement source changed');
      continue;
    }
    if (!(key in body) || (await digestJson(body[key])) !== (await digestJson(entry)))
      throw Error('Evidence input changed');
  }
  if (isFactRetirement(kind)) {
    const summary = value.preview.factRetirement;
    if (
      !summary ||
      summary.class !==
        (kind === 'evidence-deletion-fact' ? 'ADMITTED_FACT' : 'CANDIDATE_PROJECTION') ||
      summary.hostDigest !== fields.hostDigest ||
      summary.retentionPolicyId !== fields.retentionPolicyId ||
      body.participantId !== `urn:openpc:participant:${actor.participantId}`
    )
      throw Error('Retirement source changed');
  }
  if (kind === 'evidence-participant-hold') {
    const selector = z.object({ type: z.literal('PARTICIPANT') }).parse(body.selector);
    if (selector.type !== 'PARTICIPANT') throw Error('Hold scope changed');
  }
  if (
    kind === 'evidence-hold' &&
    z.object({ type: z.string() }).parse(body.selector).type === 'PARTICIPANT'
  )
    throw Error('Hold scope changed');
  return value;
}

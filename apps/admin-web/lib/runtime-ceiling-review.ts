import { z } from 'zod';
import {
  admitRuntimeCeilingSchema,
  runtimeCeilingOperation,
} from '../../../services/control-api/src/configuration/runtime-ceiling/contract';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { digestJson } from './deployment-transaction';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const ref = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u);
export const ceilingPreview = z.object({
  reviewToken: z.string().min(80),
  preview: z.object({
    kind: z.literal('runtime-ceiling'),
    candidateDigest: digest,
    candidate: admitRuntimeCeilingSchema,
    redactedFields: z.array(z.unknown()).length(0),
    authority: z.literal('NONE'),
  }),
});
export const ceilingSnapshot = z.object({
  actor: simulationActor,
  kind: z.literal('runtime-ceiling'),
  approval: z.object({
    approvalRequestId: ref,
    actionIntentId: z.string(),
    candidateDigest: digest,
    state: z.string(),
    revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
    makerSubjectRef: ref,
    checkerSubjectRef: ref.nullable(),
  }),
  candidate: z.object({
    approvalRequestId: ref,
    actionIntentId: z.string(),
    candidateDigest: digest,
    resourceRef: ref,
    expectedRevision: z.string(),
    state: z.string(),
    expiresAt: z.iso.datetime(),
    candidate: admitRuntimeCeilingSchema,
    redactedFields: z.array(z.unknown()).length(0),
    approvalUsable: z.boolean().optional(),
    makerSessionMatches: z.boolean().optional(),
    runtimeCeilingExpiredWithoutCommit: z.literal(true).optional(),
    operationRef: z.string().nullable().optional(),
    attemptId: z.uuid().optional(),
    businessIdempotencyKey: z.string().nullable().optional(),
  }),
  stepUp: z
    .object({
      actionIntentId: z.string(),
      actionIntentDigest: digest,
      resourceId: z.uuid(),
      resourceDigest: digest,
    })
    .nullable()
    .optional(),
  reviewToken: z.string().min(80).optional(),
  operation: z
    .object({ operationId: z.uuid(), state: z.string(), truthState: z.string() })
    .nullable()
    .optional(),
  result: z.record(z.string(), z.unknown()).nullable().optional(),
});
export type CeilingSnapshot = z.infer<typeof ceilingSnapshot>;
export async function validateCeilingSnapshot(
  value: unknown,
  actor: SimulationActor,
  approvalId: string,
) {
  const result = ceilingSnapshot.parse(value);
  const refId = `urn:openpc:resource:${approvalId}`;
  if (
    !sameSimulationActor(result.actor, actor) ||
    result.approval.approvalRequestId !== refId ||
    result.candidate.approvalRequestId !== refId ||
    result.approval.actionIntentId !== runtimeCeilingOperation.actionIntentId ||
    result.candidate.actionIntentId !== result.approval.actionIntentId ||
    result.approval.candidateDigest !== result.candidate.candidateDigest ||
    result.candidate.resourceRef !==
      `urn:openpc:resource:${result.candidate.candidate.resourceId}` ||
    result.candidate.expectedRevision !== result.candidate.candidate.expectedRevision ||
    (await digestJson(result.candidate.candidate)) !== result.candidate.candidateDigest
  )
    throw Error('Runtime ceiling review does not match its owner');
  return result;
}

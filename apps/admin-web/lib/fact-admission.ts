import { z } from 'zod';
import { localFactAction } from '../../../packages/ui-shell/src/local-runtime-contract';
import { simulationActor } from './event-simulation';
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const factAdmissionKey = 'openpc:fact-admission-original:v1';
export const factAdmissionRecord = z
  .object({
    command: z
      .object({
        actor: simulationActor,
        resourceRef: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u),
        etag: z.string().regex(/^"sha256:[0-9a-f]{64}"$/u),
        idempotencyKey: z.uuid(),
        body: z
          .object({
            actionIntentId: z.literal(localFactAction.downstreamActionIntentId),
            actionIntentDigest: z.literal(localFactAction.downstreamActionIntentDigest),
            expectedRevision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
            replacementDigest: digest,
            reason: z.string().min(1).max(1024),
          })
          .strict(),
      })
      .strict(),
    operationId: z.uuidv7().optional(),
  })
  .strict();
export type FactAdmissionRecord = z.infer<typeof factAdmissionRecord>;
export const factOperation = z
  .object({
    operationId: z.uuidv7(),
    resourceRef: z.string(),
    actionIntentId: z.literal(localFactAction.downstreamActionIntentId),
    intentDigest: z.literal(localFactAction.downstreamActionIntentDigest),
    idempotencyKey: z.string(),
    state: z.enum(['SUCCEEDED', 'FAILED']),
    truthState: z.enum(['SUCCESS', 'FAILED']),
  })
  .refine((value) => (value.state === 'SUCCEEDED') === (value.truthState === 'SUCCESS'));

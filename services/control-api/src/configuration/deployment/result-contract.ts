import { z } from 'zod';
import { constructorCiglResultSchema } from './constructor-result-contract.js';

const document = z.record(z.string(), z.unknown());
const result = z.strictObject({
  resultDigest: z.string().regex(/^[0-9a-f]{64}$/u),
  sequence: z.string().regex(/^[1-9][0-9]*$/u),
  observedAt: z.string(),
  status: z.strictObject({
    operationId: z.string(),
    signedTransactionHash: z.string(),
    attemptId: z.string(),
    evidenceDigest: z.string(),
    state: z.string(),
    truthState: z.string(),
  }),
  outcome: z.strictObject({
    attempt: document.nullable(),
    occurrence: document.nullable(),
    invalidation: document.nullable(),
  }),
  association: document.nullable(),
});
export const deploymentProjectionReadbackSchema = z.discriminatedUnion('identity', [
  result.extend({
    identity: z.literal('PC-DEPLOYMENT-JOURNAL-PROJECTION-1'),
    authority: z.literal('OBSERVATION_ONLY'),
  }),
  result.extend({
    identity: z.literal('PC-DEPLOYMENT-JOURNAL-PROJECTION-2'),
    authority: z.literal('OBSERVATION_ONLY'),
    constructorCigl: constructorCiglResultSchema,
  }),
  result.extend({
    identity: z.literal('PC-DEPLOYMENT-NO-START-CLOSURE-1'),
    authority: z.literal('NONE'),
    status: result.shape.status.extend({
      state: z.literal('REJECTED'),
      truthState: z.literal('NOT_BROADCAST'),
    }),
    outcome: z.strictObject({ attempt: z.null(), occurrence: z.null(), invalidation: z.null() }),
    association: z.null(),
  }),
]);
export const deploymentRejectionReadbackSchema = result.extend({
  identity: z.literal('PC-DEPLOYMENT-RESERVATION-REJECTION-1'),
  authority: z.literal('NONE'),
});

import { z } from 'zod';
import { digestSchema, resourceUrnSchema } from '../resource-contracts.js';
import { constructorCiglResultSchema } from './constructor-result-contract.js';

/** A fresh governed command over exact signed bytes. Preparation approval is
 * not reused as execution approval, and callers cannot provide custody claims. */
export const createDeploymentSubmissionSchema = z.strictObject({
  resourceId: z.uuidv7().optional(),
  actionIntentId: z.literal('ACT-DEPLOYMENT_SUBMISSIONS_CREATE_RESOURCE-V1'),
  actionIntentDigest: digestSchema,
  reason: z.string().min(1).max(1024),
  deploymentIntentId: resourceUrnSchema.refine((v) => v.startsWith('urn:openpc:resource:')),
  predecessorOperationId: resourceUrnSchema
    .refine((v) => v.startsWith('urn:openpc:operation:'))
    .optional(),
  signedTransaction: z
    .string()
    .regex(/^0x(?:[0-9a-f]{2})+$/u)
    .max(262_146),
});

export type CreateDeploymentSubmission = z.infer<typeof createDeploymentSubmissionSchema>;

const evidenceDocument = z.record(z.string(), z.unknown()).nullable();
/** Documents are validated by the shared signed projection owner before this
 * filtered management representation can be released. No raw trace or key. */
export const deploymentSubmissionResponseSchema = z
  .strictObject({
    deploymentSubmissionId: resourceUrnSchema,
    operationId: z.string().startsWith('urn:openpc:operation:'),
    state: z.enum(['ACCEPTED', 'WRITE_AMBIGUITY', 'SUCCEEDED', 'FAILED', 'REORG']),
    truthState: z.enum(['UNKNOWN', 'WRITE_AMBIGUITY', 'SUCCESS', 'FAILED', 'REORG', 'UNAVAILABLE']),
    revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
    runtimePermission: z.literal('NONE'),
    attempt: evidenceDocument,
    occurrence: evidenceDocument,
    invalidation: evidenceDocument,
    association: evidenceDocument,
    associationCurrent: z.boolean(),
    resultSchemaVersion: z
      .enum(['PC-DEPLOYMENT-JOURNAL-PROJECTION-2', 'PC-DEPLOYMENT-NO-START-CLOSURE-1'])
      .optional(),
    noStartClosure: z
      .strictObject({
        state: z.literal('CLOSED_NO_START'),
        broadcasts: z.literal(0),
        resultDigest: z.string().regex(/^[0-9a-f]{64}$/u),
        observedAt: z.string(),
        sequence: z.string().regex(/^[1-9][0-9]*$/u),
      })
      .optional(),
    constructorCigl: constructorCiglResultSchema.optional(),
  })
  .superRefine((result, context) => {
    if (
      (result.resultSchemaVersion === 'PC-DEPLOYMENT-JOURNAL-PROJECTION-2') !==
      (result.constructorCigl !== undefined)
    )
      context.addIssue({
        code: 'custom',
        message: 'Constructor result requires its V2 schema marker.',
      });
    if (
      (result.resultSchemaVersion === 'PC-DEPLOYMENT-NO-START-CLOSURE-1') !==
        (result.noStartClosure !== undefined) ||
      (result.noStartClosure &&
        (result.state !== 'FAILED' ||
          result.truthState !== 'FAILED' ||
          result.attempt !== null ||
          result.occurrence !== null ||
          result.association !== null ||
          result.associationCurrent))
    )
      context.addIssue({
        code: 'custom',
        message: 'No-start closure requires a terminal no-effect readback.',
      });
    if (
      result.constructorCigl &&
      result.state === 'SUCCEEDED' &&
      result.constructorCigl.outcome !== 'MATCHED'
    )
      context.addIssue({
        code: 'custom',
        message: 'Successful deployment requires matched constructor evidence.',
      });
  });

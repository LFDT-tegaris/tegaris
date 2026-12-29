import { z } from 'zod';
import { collectionResponseSchema } from '../../control-api/src/configuration/resource-contracts.js';

const urn = (kind: string) =>
  z
    .string()
    .regex(
      new RegExp(
        `^urn:openpc:${kind}:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
        'u',
      ),
    );
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const timestamp = z
  .string()
  .datetime()
  .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/u);
/** Same resource shape as version detail; collection cursors use the existing scoped read protocol. */
export const policyVersionReadSchema = z.strictObject({
  policyVersionId: urn('policy-version'),
  policySetId: urn('policy-set'),
  semanticVersion: z.string().regex(/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u),
  normalizedPolicyDigest: digest,
  dependencyClosureDigest: digest,
  state: z.enum(['DRAFT', 'VALIDATED', 'APPROVED', 'PUBLISHED', 'ACTIVE', 'SUPERSEDED', 'RETIRED']),
  revision: z.string().regex(/^[1-9][0-9]*$/u),
  createdAt: timestamp,
  updatedAt: timestamp,
});
export const policyVersionReadPageSchema = collectionResponseSchema(policyVersionReadSchema);
export const policyVersionSummarySchema = policyVersionReadSchema.pick({
  policyVersionId: true,
  policySetId: true,
  semanticVersion: true,
  state: true,
  updatedAt: true,
});
export const policyVersionSummaryPageSchema = collectionResponseSchema(policyVersionSummarySchema);

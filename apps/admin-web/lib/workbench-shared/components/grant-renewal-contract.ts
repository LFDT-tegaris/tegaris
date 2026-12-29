import { z } from 'zod';
import {
  approvalResumePurposeSchema,
  approvalCheckerRoutingSchema,
} from '../../../../../packages/security-kernel/src/approval-review';
import { grantProposal, grantStepUp, savedGrantReview } from './grant-workflow-contract';

export const grantRenewalSelector = z.strictObject({
  originalApprovalId: z.uuidv7(),
  grantId: z.uuidv7(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
});
export const grantRenewalIntent = grantRenewalSelector.extend({
  renewalKey: z
    .string()
    .min(16)
    .max(128)
    .regex(/^[A-Za-z0-9._~-]+$/u),
  purpose: approvalResumePurposeSchema,
  operationRef: z
    .string()
    .regex(/^urn:openpc:operation:[0-9a-f-]{36}$/u)
    .optional(),
});
export const grantRenewalPreview = z.strictObject({
  intent: grantRenewalIntent,
  reviewToken: z.string().min(80).max(65536),
  proposal: grantProposal,
  checkerRouting: approvalCheckerRoutingSchema,
  stepUp: grantStepUp,
});
export const grantRenewalRestored = z.strictObject({
  intent: grantRenewalIntent,
  restored: savedGrantReview,
  proposal: grantProposal,
});
export type GrantRenewalIntent = z.infer<typeof grantRenewalIntent>;
export type GrantRenewalPreview = z.infer<typeof grantRenewalPreview>;
export type GrantRenewalRestored = z.infer<typeof grantRenewalRestored>;

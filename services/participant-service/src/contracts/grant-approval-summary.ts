import { z } from 'zod';

export const grantApprovalSummaryLimit = 50;
/** Preserve the existing two-lane read bound when batching moves into the owner. */
export const grantApprovalSummaryAuthorizationLanes = 2;
export const grantApprovalSelector = z.strictObject({
  approvalRequestId: z.uuid(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
});
export type GrantApprovalSelector = z.infer<typeof grantApprovalSelector>;
export const grantApprovalSummary = grantApprovalSelector.extend({
  mutation: z.enum(['CREATE', 'REVOKE', 'NARROW_SCOPE']),
  kind: z.enum(['assignment', 'delegation']),
  principalId: z.uuid(),
  roleId: z.uuid().nullable(),
});
export type GrantApprovalSummary = z.infer<typeof grantApprovalSummary>;
export type GrantApprovalSummarySource = GrantApprovalSummary & {
  resourceId: string;
  requiresOther: boolean;
};

export const grantApprovalSummaryErrors = {
  invalidQuery: 'PC-IDENTITY-1009',
} as const;
export const grantApprovalListItem = grantApprovalSummary
  .pick({ approvalRequestId: true, mutation: true, kind: true })
  .extend({
    approvalRequestId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u),
    state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
    createdAt: z.string().datetime(),
  });
export type GrantApprovalListItem = z.infer<typeof grantApprovalListItem>;

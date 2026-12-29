/** Bounds for the compact grant-approval table, independent of owner batch limits. */
export const grantApprovalPagination = {
  defaultPageSize: 10,
  maxPageSize: 15,
} as const;

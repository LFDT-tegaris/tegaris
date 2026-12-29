import { z } from 'zod';
import { recoveryActor } from './recovery-workflow';
export const moduleSummary = z.strictObject({
  moduleId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u),
  name: z.string(),
  semanticVersion: z.string(),
  manifestDigest: z.string(),
  supportProfile: z.enum(['R1', 'FUTURE_CONDITIONAL', 'EXCLUDED']),
  state: z.enum(['REGISTERED', 'INSTALLED', 'ACTIVE', 'DISABLED', 'RETIRED', 'UNINSTALLED']),
  revision: z.string(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export const moduleCataloguePage = z.object({
  actor: recoveryActor,
  items: z.array(moduleSummary),
  nextCursor: z.string().nullable(),
});
export const moduleDetail = z.object({ actor: recoveryActor, item: moduleSummary });
export type ModuleSummary = z.infer<typeof moduleSummary>;

export const moduleApprovalPage = z.object({
  actor: recoveryActor,
  items: z.array(
    z.object({
      approvalRequestId: z.string(),
      actionIntentId: z.string(),
      state: z.string(),
      createdAt: z.string(),
    }),
  ),
  nextCursor: z.string().nullable(),
});

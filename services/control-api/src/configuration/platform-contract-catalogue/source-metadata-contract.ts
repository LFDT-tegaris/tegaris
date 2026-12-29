import { z } from 'zod';
import { openPcUrnSchema } from '../resource-contracts.js';

const sourceState = z.enum(['ACTIVE', 'QUARANTINED', 'RETIRED']);
/** Only the exact version assigned to the caller's binding, not a Root directory. */
export const allocatedSourceVersionSchema = z.strictObject({
  versionId: openPcUrnSchema,
  versionLabel: z.string().min(1).max(64),
  revision: z.string().regex(/^[1-9][0-9]*$/u),
  state: sourceState,
  contractState: sourceState,
});
export type AllocatedSourceVersion = z.infer<typeof allocatedSourceVersionSchema>;

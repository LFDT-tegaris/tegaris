import { z } from 'zod';
import { MAX_ABI_ITEMS } from './limits.js';
import { digestSchema, openPcUrnSchema } from '../resource-contracts.js';
import { allocatedSourceVersionSchema } from '../platform-contract-catalogue/source-metadata-contract.js';

export const allocationAvailabilitySchema = z.enum([
  'AVAILABLE',
  'SOURCE_UNAVAILABLE',
  'REVOKED',
  'UNALLOCATED',
  'LEGACY',
  'UNAVAILABLE',
]);

/** Current selectable method ceiling, never an invocation permission. */
export const bindingMethodCatalogueSchema = z.strictObject({
  runtimeBindingId: openPcUrnSchema,
  bindingRevision: z.string().regex(/^[1-9][0-9]*$/u),
  abiDigest: digestSchema,
  availability: allocationAvailabilitySchema.optional(),
  allocation: z
    .strictObject({
      allocationId: openPcUrnSchema,
      revision: z.string().nullable(),
      state: z.string().max(64).nullable(),
      sourceVersion: allocatedSourceVersionSchema.nullable().optional(),
    })
    .nullable(),
  signatures: z.array(z.string().min(1).max(4096)).max(MAX_ABI_ITEMS),
});

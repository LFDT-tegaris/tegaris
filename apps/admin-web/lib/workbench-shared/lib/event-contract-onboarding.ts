import { z } from 'zod';
import {
  digestSchema,
  resourceUrnSchema,
  collectionResponseSchema,
} from '../../../../../services/control-api/src/configuration/resource-contracts';
import { eventActorSchema } from './event-contracts';

// Browser projections contain only the owner fields used by this handoff.
export const abiReuseChoiceSchema = z.object({
  abiArtifactId: resourceUrnSchema,
  abiDigest: digestSchema,
  provenance: z.object({
    source: z.string(),
    locator: z.string(),
    retrievedAt: z.string(),
    sourceDigest: digestSchema,
  }),
  createdAt: z.string(),
});
export const logicalContractChoiceSchema = z.object({
  logicalContractId: resourceUrnSchema,
  displayName: z.string(),
});
export const eventBindingHandoffSchema = z.object({
  runtimeBindingId: resourceUrnSchema,
  logicalContractId: resourceUrnSchema,
  abiArtifactId: resourceUrnSchema,
  abiDigest: digestSchema,
  contractAddress: z.string().regex(/^0x[0-9a-fA-F]{40}$/u),
  state: z.enum(['BOUND', 'QUARANTINED', 'RETIRED']),
});
export const abiReusePageSchema = collectionResponseSchema(abiReuseChoiceSchema).extend({
  actor: eventActorSchema,
  abiDigest: digestSchema,
});

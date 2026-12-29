import { z } from 'zod';
import { eventDescriptorSchema } from '../../../../../services/control-api/src/configuration/contract-abi/event-contracts';
import { inspectionActorKey } from './contract-method-inspection';
import type { PolicyWorkflowActorBinding } from '../components/policy-workflow-storage';

export const eventActorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
  contextEpoch: z.string(),
});
export const eventContractChoiceSchema = z.object({
  runtimeBindingId: z.string(),
  revision: z.string(),
  abiDigest: z.string(),
  contractAddress: z.string(),
  chainId: z.string(),
  networkId: z.string(),
  logicalName: z.string(),
  displayName: z.string(),
  state: z.enum(['BOUND', 'QUARANTINED', 'RETIRED']),
});
export type EventContractChoice = z.infer<typeof eventContractChoiceSchema>;
export const eventContractPageSchema = z.object({
  actor: eventActorSchema,
  items: z.array(eventContractChoiceSchema),
  nextCursor: z.string().nullable(),
  total: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
export const selectedEventCatalogueSchema = z.object({
  actor: eventActorSchema,
  runtimeBindingId: z.string(),
  bindingRevision: z.string(),
  abiDigest: z.string(),
  events: z.array(eventDescriptorSchema),
});
export type SelectedEventCatalogue = z.infer<typeof selectedEventCatalogueSchema>;

export function eventActorMatches(
  actual: PolicyWorkflowActorBinding,
  expected: PolicyWorkflowActorBinding,
): boolean {
  return inspectionActorKey(actual) === inspectionActorKey(expected);
}

export const eventActorKey = inspectionActorKey;

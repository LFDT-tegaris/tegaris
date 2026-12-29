import { z } from 'zod';
import type { EventPolicyAuthoring } from '../event-policy-contract.js';
import { coreCommand } from './policy-core-command.js';
import { ContractError, policyErrors } from './errors.js';

const responseSchema = z.strictObject({
  identity: z.literal('PC-EVENT-PREDICATES-1'),
  filter: z.strictObject({
    indexedTopics: z.record(z.string(), z.array(z.string())),
    fromBlock: z.string().optional(),
    toBlock: z.string().optional(),
  }),
});
/** The native owner implements the ABI encoding matrix once for both use cases. */
export function encodeEventPredicates(input: {
  canonicalAbi: readonly unknown[];
  eventSignature: string;
  predicates: EventPolicyAuthoring['events'][number]['predicates'];
  fromBlock?: string;
  toBlock?: string;
}) {
  const output = responseSchema.safeParse(
    coreCommand('ENCODE_EVENT_PREDICATES', {
      ...input,
      fromBlock: input.fromBlock ?? null,
      toBlock: input.toBlock ?? null,
    }),
  );
  if (!output.success)
    throw new ContractError(policyErrors.invalidSemantics, 'Event predicates rejected');
  return output.data.filter;
}

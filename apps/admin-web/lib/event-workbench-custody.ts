import { z } from 'zod';
import { eventPolicyVersionSubmissionSchema } from '../../../services/module-registry/src/event-policy-contract';
import { eventVersionReferenceSchema } from './workbench-shared/components/event-policy/version-readback';
import type { SimulationActor } from './event-simulation';
import { sameSimulationActor, simulationActor } from './event-simulation';

const versionIntent = z.strictObject({
  body: z.string().max(1_048_576),
  key: z.string().regex(/^event-policy-version-[0-9a-f-]{36}$/u),
  outcome: z.enum(['UNKNOWN', 'ACCEPTED', 'REJECTED']),
  summary: z.strictObject({
    policyName: z.string(),
    roleName: z.string(),
    contractName: z.string(),
    address: z.string(),
    chainId: z.string(),
    events: z.array(z.string()),
  }),
  operationId: z.uuidv7().optional(),
  versionRef: eventVersionReferenceSchema.optional(),
  rejectionTraceId: z.uuid().optional(),
});

export function validEventVersionIntent(value: unknown): value is z.infer<typeof versionIntent> {
  const parsed = versionIntent.safeParse(value);
  if (!parsed.success || (parsed.data.outcome === 'ACCEPTED' && !parsed.data.versionRef))
    return false;
  try {
    return eventPolicyVersionSubmissionSchema.safeParse(JSON.parse(parsed.data.body)).success;
  } catch {
    return false;
  }
}

/** Inspect without using Workbench's destructive read for foreign or malformed state. */
export function eventPolicyStateConflict<T>(
  key: string,
  actor: SimulationActor,
  valid: (value: unknown) => value is T,
): boolean {
  try {
    const storage = globalThis.localStorage;
    if (!storage) return true;
    const raw = storage.getItem(key);
    if (raw === null) return false;
    const envelope = z
      .object({ actor: simulationActor, value: z.unknown() })
      .safeParse(JSON.parse(raw));
    return (
      !envelope.success ||
      !sameSimulationActor(envelope.data.actor, actor) ||
      !valid(envelope.data.value)
    );
  } catch {
    return true;
  }
}

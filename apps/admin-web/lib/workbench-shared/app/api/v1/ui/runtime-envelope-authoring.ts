import { z } from 'zod';
import { runtimeInvocationCapabilities } from '../../../../../../../../packages/security-kernel/src/runtime-invocation-capabilities';
import { factProducerScope } from '../../../../../../../../packages/security-kernel/src/identity-envelope/scope-facets';
import type { EnvelopeScope } from '../../../../../../../../packages/security-kernel/src/identity-envelope/types';

const resource = z
  .union([
    z.uuidv7(),
    z
      .string()
      .regex(
        /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      ),
  ])
  .transform((value) => (value.startsWith('urn:') ? value : `urn:openpc:resource:${value}`));

export const runtimeEnvelopeSelectionFields = {
  scopeKind: z.enum(['RUNTIME', 'FACT_PRODUCER']).default('RUNTIME'),
  capabilityIds: z.array(z.enum(runtimeInvocationCapabilities)).max(7),
  resourceIds: z.array(resource).min(1).max(16),
  targetProfileIds: z
    .array(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9:._/-]{0,159}$/u))
    .max(16)
    .default([]),
  riskClasses: z
    .array(z.enum(['BREAK_GLASS', 'HIGH', 'LOW', 'STANDARD']))
    .min(1)
    .max(4)
    .default(['LOW']),
};
const selection = z.object({
  ...runtimeEnvelopeSelectionFields,
  targetParticipantId: z.uuid(),
  targetPrivacyDomainId: z.uuid(),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
});

/** The existing typed envelope workflow signs one facet. A service action is
 * never combined with a human's invocation scope or inferred from a role name. */
export function authoredRuntimeEnvelopeScope(
  input: z.infer<typeof selection>,
  validFromNs: string,
  validUntilNs: string,
): EnvelopeScope | undefined {
  const selected = selection.parse(input);
  const empty = {
    participantIds: [],
    privacyDomainIds: [],
    resourceIds: [],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: [],
  };
  const resources = [...new Set(selected.resourceIds)].sort();
  const service = selected.scopeKind === 'FACT_PRODUCER';
  if (
    service &&
    (selected.capabilityIds.length !== 0 ||
      selected.targetProfileIds.length !== 0 ||
      selected.makerCheckerRequired ||
      selected.stepUpRequired ||
      selected.riskClasses.length !== 1 ||
      selected.riskClasses[0] !== 'STANDARD')
  )
    return undefined;
  return {
    administration: service
      ? factProducerScope(selected.targetParticipantId, selected.targetPrivacyDomainId, resources)
      : { ...empty, actionIntentIds: [] },
    runtime: service
      ? { ...empty, capabilityIds: [] }
      : {
          participantIds: [selected.targetParticipantId],
          privacyDomainIds: [selected.targetPrivacyDomainId],
          resourceIds: resources,
          dataClasses: [],
          targetProfileIds: [...new Set(selected.targetProfileIds)].sort(),
          riskClasses: [...new Set(selected.riskClasses)].sort(),
          capabilityIds: [...new Set(selected.capabilityIds)].sort(),
        },
    validFromNs,
    validUntilNs,
    makerCheckerRequired: selected.makerCheckerRequired,
    stepUpRequired: selected.stepUpRequired,
    onwardDelegationDepth: 0,
  };
}

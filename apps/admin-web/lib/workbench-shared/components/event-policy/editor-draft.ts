import { z } from 'zod';
import { eventContractChoiceSchema } from '../../lib/event-contracts';
import {
  eventPolicyAuthoringSchema,
  eventPolicyLimits,
  eventTopicEncodings,
} from '../../../../../../services/module-registry/src/event-policy-contract';
import { eventAuthoringBaseSchema } from '../../../../../../services/module-registry/src/event-authoring-context-contract';
import { eventPolicyLifecycleReadSchema } from '../../../../../../services/module-registry/src/event-policy-read-contract';
import {
  policySetCreateDraftSchema,
  policySetNameMaximumCharacters,
  policySetSchema,
} from '../../lib/policy-set-contract';
export const eventPolicyIdentityRequestSchema = policySetCreateDraftSchema;
const identityCreation = z
  .object({
    request: eventPolicyIdentityRequestSchema,
    outcome: z.enum(['UNKNOWN', 'ACCEPTED']),
    operationId: z.uuid().optional(),
    policySetId: policySetSchema.shape.policySetId.optional(),
  })
  .refine(
    (value) => value.outcome !== 'ACCEPTED' || Boolean(value.policySetId && value.operationId),
  );
export const eventEditorVersionCharacters = 128;
export const eventEditorDraftMaximumBytes = 1_048_576;
const rule = eventPolicyAuthoringSchema.shape.events.element;
// Drafts retain incomplete text; the submission schema remains the execution boundary.
export const eventDefinitionDraftSchema = z.object({
  contract: eventContractChoiceSchema.optional(),
  role: z.object({ id: z.string(), label: z.string(), roleId: z.string().optional() }).optional(),
  base: eventAuthoringBaseSchema.nullable().optional(),
  rules: z
    .array(
      z.object({
        signature: rule.shape.signature,
        predicates: z.array(
          z.object({
            inputIndex: rule.shape.predicates.element.shape.inputIndex,
            values: z.array(z.object({ encoding: z.enum(eventTopicEncodings), value: z.string() })),
          }),
        ),
        fromBlock: z.string().max(eventPolicyLimits.blockDigits).optional(),
        toBlock: z.string().max(eventPolicyLimits.blockDigits).optional(),
      }),
    )
    .max(eventPolicyLimits.rules),
});
export type EventDefinitionDraft = z.infer<typeof eventDefinitionDraftSchema>;
export const eventEditorDraftSchema = z.object({
  stage: z.enum(['identity', 'contract', 'readers', 'review']),
  policySetId: z.string(),
  policyName: z.string().max(policySetNameMaximumCharacters).optional(),
  policySetCreation: identityCreation.optional(),
  semanticVersion: z.string().max(eventEditorVersionCharacters),
  reason: z.string().max(1024),
  definition: eventDefinitionDraftSchema,
  seed: z
    .object({
      mode: z.enum(['EDIT', 'CLONE']),
      source: eventPolicyLifecycleReadSchema,
      rules: eventDefinitionDraftSchema.shape.rules,
    })
    .optional(),
  cloneTargetId: z.string().optional(),
});
export type EventEditorDraft = z.infer<typeof eventEditorDraftSchema>;
export function emptyEventEditorDraft(): EventEditorDraft {
  return {
    stage: 'identity',
    policySetId: '',
    semanticVersion: '1.0.0',
    reason: 'Grant the selected events to the selected runtime role.',
    definition: { rules: [] },
  };
}

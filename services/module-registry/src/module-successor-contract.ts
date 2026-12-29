import { moduleInventoryLimit } from './domain/module-release-limits.js';
import { z } from 'zod';
import { moduleSuccessorOperation } from '../../../packages/security-kernel/src/module-mutation-operations.js';
import {
  moduleCommandDigestSchema as digest,
  moduleCommandRevisionSchema as revision,
  moduleResourceRefSchema,
} from './module-command-contract.js';

export { moduleSuccessorOperation };

const version = z.string().regex(/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u);
const positiveRevision = revision.refine((value) => value !== '0');

/** Caller supplies exact immutable references; graph/state/evidence come from owners. */
export const moduleSuccessorMemberSchema = z.strictObject({
  targetRef: moduleResourceRefSchema,
  moduleId: z.string().regex(/^pc\.[a-z][a-z0-9.-]{1,126}$/u),
  expectedRevision: positiveRevision,
  currentVersion: version,
  currentManifestDigest: digest,
  currentGeneration: positiveRevision,
  successorVersion: version,
  successorManifestDigest: digest,
});

export const moduleSuccessorMembersSchema = z
  .array(moduleSuccessorMemberSchema)
  .min(1)
  .max(moduleInventoryLimit)
  .superRefine((members, context) => {
    const ids = members.map((member) => member.moduleId);
    const targets = members.map((member) => member.targetRef);
    if (
      new Set(ids).size !== ids.length ||
      new Set(targets).size !== targets.length ||
      ids.some((id, index) => index > 0 && ids[index - 1]! >= id)
    )
      context.addIssue({
        code: 'custom',
        message: 'Replacement members must be unique and ordered by module ID.',
      });
  });

export const moduleSuccessorEvidenceSchema = z.strictObject({
  migrationStrategy: z.literal('EXPAND_MIGRATE_CONTRACT'),
  preservationDigest: digest,
  comparisonDigest: digest,
});

export const moduleSuccessorSchema = z
  .strictObject({
    actionIntentId: z.literal(moduleSuccessorOperation.actionIntentId),
    actionIntentDigest: digest,
    expectedRevision: positiveRevision,
    targetRef: moduleResourceRefSchema,
    sourceDigest: digest,
    successorDigest: digest,
    members: moduleSuccessorMembersSchema,
    evidence: moduleSuccessorEvidenceSchema,
    reason: z.string().trim().min(10).max(1024),
  })
  .superRefine((value, context) => {
    const anchor = value.members.find((member) => member.targetRef === value.targetRef);
    if (!anchor || anchor.expectedRevision !== value.expectedRevision)
      context.addIssue({
        code: 'custom',
        message: 'The reviewed anchor must be an exact replacement member.',
      });
  });

export type ModuleSuccessor = z.infer<typeof moduleSuccessorSchema>;

export const moduleSuccessorSelectionSchema = z.strictObject({
  targetRef: moduleResourceRefSchema,
  expectedRevision: positiveRevision,
  comparisonDigest: digest,
});
/** Owner-derived immutable preparation; the normal review adds action/reason. */
export const moduleSuccessorPreparationSchema = z.strictObject({
  targetRef: moduleResourceRefSchema,
  expectedRevision: positiveRevision,
  sourceDigest: digest,
  successorDigest: digest,
  members: moduleSuccessorMembersSchema,
  evidence: moduleSuccessorEvidenceSchema,
});

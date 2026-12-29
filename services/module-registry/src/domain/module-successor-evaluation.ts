import { moduleInventoryLimit } from './module-release-limits.js';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import {
  moduleCommandDigestSchema,
  moduleCommandRevisionSchema,
} from '../module-command-contract.js';
import {
  moduleSuccessorEvidenceSchema,
  moduleSuccessorOperation,
} from '../module-successor-contract.js';
import { canonicalJson } from './canonical-json.js';
import { ContractError, moduleErrors } from './errors.js';
import type { prepareModuleSuccessor } from './module-successor-preparation.js';

const hexDigest = z.string().regex(/^[0-9a-f]{64}$/u);
const bytes = z.string().regex(/^(?:[0-9a-f]{2})+$/u);
const effectSchema = z.strictObject({
  moduleId: z.string(),
  installationId: z.uuidv7(),
  beforeRevision: moduleCommandRevisionSchema,
  afterRevision: moduleCommandRevisionSchema,
  beforeVersion: z.string(),
  afterVersion: z.string(),
  beforeManifestDigest: moduleCommandDigestSchema,
  afterManifestDigest: moduleCommandDigestSchema,
  beforeGeneration: moduleCommandRevisionSchema,
  afterGeneration: moduleCommandRevisionSchema,
});
const outputSchema = z.strictObject({
  result: z.strictObject({
    identity: z.literal('PC-MODULE-SUCCESSOR-1/PC-CBOR-1'),
    authority: z.literal('SIMULATION_ONLY'),
    runtimePermission: z.literal('NONE'),
    inputDigest: hexDigest,
    sourceDigest: moduleCommandDigestSchema,
    successorDigest: moduleCommandDigestSchema,
    effects: z.array(effectSchema).min(1).max(moduleInventoryLimit),
    evidence: moduleSuccessorEvidenceSchema,
  }),
  inputBytes: bytes,
  resultBytes: bytes,
  resultDigest: hexDigest,
});

/** Checked production evaluator output. Evidence references must separately be
 * admitted by the preparation owner; simulation never establishes their truth. */
export function evaluateModuleSuccessor(
  prepared: ReturnType<typeof prepareModuleSuccessor>,
  scope: {
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly authorityDigest: Buffer;
  },
) {
  if (scope.authorityDigest.length !== 32) throw new ContractError(moduleErrors.untrustedEvidence);
  const input = {
    operation: moduleSuccessorOperation.catalogOperationId,
    participantId: scope.participantId,
    privacyDomainId: scope.privacyDomainId,
    authorityDigest: `sha256:${scope.authorityDigest.toString('hex')}`,
    expectedSourceDigest: prepared.sourceDigest,
    expectedSuccessorDigest: prepared.successorDigest,
    sourceBindings: prepared.sourceBindings,
    before: prepared.before,
    after: prepared.after,
    members: prepared.descriptor.members.map((member) => ({
      moduleId: member.moduleId,
      installationId: member.targetRef.slice('urn:openpc:resource:'.length),
      expectedRevision: member.expectedRevision,
    })),
    evidence: prepared.descriptor.evidence,
  };
  const executable =
    process.env.OPENPC_POLICY_CORE_BIN ??
    fileURLToPath(new URL('../../../../target/debug/openpc-policy-evaluator', import.meta.url));
  let output: z.infer<typeof outputSchema>;
  try {
    output = outputSchema.parse(
      JSON.parse(
        execFileSync(executable, [], {
          encoding: 'utf8',
          timeout: 10_000,
          maxBuffer: 2 * 1024 * 1024,
          windowsHide: true,
          input: JSON.stringify({ command: 'MODULE_SUCCESSOR_SIMULATION', value: input }),
        }),
      ),
    );
  } catch {
    throw new ContractError(moduleErrors.incompatibleRelease, 'successor evaluation rejected');
  }
  const inputCbor = Buffer.from(output.inputBytes, 'hex');
  const resultCbor = Buffer.from(output.resultBytes, 'hex');
  const resultDigest = createHash('sha256').update(resultCbor).digest();
  const expectedEffects = prepared.members.map(({ descriptor, generation }) => ({
    moduleId: descriptor.moduleId,
    installationId: descriptor.targetRef.slice('urn:openpc:resource:'.length),
    beforeRevision: descriptor.expectedRevision,
    afterRevision: (BigInt(descriptor.expectedRevision) + 1n).toString(),
    beforeVersion: descriptor.currentVersion,
    afterVersion: descriptor.successorVersion,
    beforeManifestDigest: descriptor.currentManifestDigest,
    afterManifestDigest: descriptor.successorManifestDigest,
    beforeGeneration: descriptor.currentGeneration,
    afterGeneration: generation,
  }));
  if (
    createHash('sha256').update(inputCbor).digest('hex') !== output.result.inputDigest ||
    resultDigest.toString('hex') !== output.resultDigest ||
    output.result.sourceDigest !== prepared.sourceDigest ||
    output.result.successorDigest !== prepared.successorDigest ||
    canonicalJson(output.result.effects) !== canonicalJson(expectedEffects) ||
    canonicalJson(output.result.evidence) !== canonicalJson(prepared.descriptor.evidence)
  )
    throw new ContractError(moduleErrors.incompatibleRelease);
  return { inputCbor, resultCbor, resultDigest, result: output.result };
}

import { expect, it } from 'vitest';
import {
  createCiglAnalysisSchema,
  completeCiglAnalysisSchema,
  reviewCiglAnalysisSchema,
} from './analysis-contract.js';

const id = '019963de-8824-7000-8000-000000000001';
const ref = `urn:openpc:resource:${id}`;
const digest = `sha256:${'ab'.repeat(32)}`;
const command = {
  actionIntentId: 'ACT-CIGL_ANALYSES_CREATE_RESOURCE-V1',
  actionIntentDigest: digest,
  reason: 'Review live method interactions',
  definition: {
    targetRuntimeId: ref,
    expectedGenerationDigest: digest,
    runtimeBindingId: ref,
    contractMethodPolicyId: ref,
    expectedRuntimeBindingRevision: '1',
    expectedMethodRevision: '1',
    workloadId: `urn:openpc:workload:${id}`,
    transactionHash: `0x${'12'.repeat(32)}`,
    expiresInSeconds: 300,
  },
};

it('accepts a disjoint unsigned read job and preserves the exact legacy definition', () => {
  const { transactionHash, ...sources } = command.definition;
  const definition = {
    ...sources,
    schemaVersion: '2.0',
    executionKind: 'ETH_CALL',
    executionContextVersion: '1.0',
    callIntentDigest: digest,
    expiresInSeconds: 900,
  };
  expect(createCiglAnalysisSchema.parse({ ...command, definition }).definition).toEqual(definition);
  expect(createCiglAnalysisSchema.parse(command).definition).toEqual(command.definition);
  for (const change of [
    { schemaVersion: '1.0' },
    { executionKind: 'RAW_SUBMISSION' },
    { executionContextVersion: '2.0' },
    { callIntentDigest: transactionHash },
    { transactionHash: transactionHash },
    { params: [{ to: ref, data: '0x' }, 'latest'] },
    { expiresInSeconds: 901 },
    { ready: true },
    { signedTransaction: '0x02' },
  ]) {
    expect(
      createCiglAnalysisSchema.safeParse({ ...command, definition: { ...definition, ...change } })
        .success,
    ).toBe(false);
  }
  for (const field of [
    'schemaVersion',
    'executionKind',
    'executionContextVersion',
    'callIntentDigest',
  ]) {
    const incomplete: Record<string, unknown> = { ...definition };
    delete incomplete[field];
    expect(createCiglAnalysisSchema.safeParse({ ...command, definition: incomplete }).success).toBe(
      false,
    );
    expect(
      createCiglAnalysisSchema.safeParse({
        ...command,
        definition: {
          ...command.definition,
          [field]: definition[field as keyof typeof definition],
        },
      }).success,
    ).toBe(false);
  }
});
it('binds action review to the observed revision without accepting a profile or permissions', () => {
  const input = {
    actionIntentId: 'ACT-CIGL_ANALYSES_REVIEW_RESOURCE-V1',
    actionIntentDigest: digest,
    reason: 'Review discovered actions',
    targetRef: ref,
    expectedRevision: '2',
    review: {
      analysisDigest: digest,
      actions: [{ actionDigest: digest, maximumValue: Array(32).fill(0) }],
      program: null,
    },
  };
  expect(reviewCiglAnalysisSchema.safeParse(input).success).toBe(true);
  for (const change of [
    { expectedRevision: '1' },
    { targetRef: undefined },
    { profile: { active: true } },
    { runtimePermission: 'ALLOW' },
  ])
    expect(reviewCiglAnalysisSchema.safeParse({ ...input, ...change }).success).toBe(false);
  for (const maximumValue of [[], Array(32).fill(-1), Array(32).fill(256), Array(31).fill(0)])
    expect(
      reviewCiglAnalysisSchema.safeParse({
        ...input,
        review: { ...input.review, actions: [{ actionDigest: digest, maximumValue }] },
      }).success,
    ).toBe(false);
});
it('accepts only bounded job references, never transaction bytes or caller-produced authority', () => {
  expect(createCiglAnalysisSchema.safeParse(command).success).toBe(true);
  for (const field of [
    'signedTransaction',
    'frames',
    'analysis',
    'ready',
    'capsuleDigest',
    'participantId',
    'verificationKey',
  ]) {
    expect(createCiglAnalysisSchema.safeParse({ ...command, [field]: 'supplied' }).success).toBe(
      false,
    );
    expect(
      createCiglAnalysisSchema.safeParse({
        ...command,
        definition: { ...command.definition, [field]: 'supplied' },
      }).success,
    ).toBe(false);
  }
  for (const change of [
    { expiresInSeconds: 29 },
    { expiresInSeconds: 901 },
    { expiresInSeconds: 30.5 },
    { workloadId: ref },
    { targetRuntimeId: id },
    { expectedMethodRevision: '01' },
    { transactionHash: digest },
  ])
    expect(
      createCiglAnalysisSchema.safeParse({
        ...command,
        definition: { ...command.definition, ...change },
      }).success,
    ).toBe(false);
});
it('requires an exact target and immutable first revision for signed observation import', () => {
  const complete = {
    actionIntentId: 'ACT-CIGL_ANALYSES_UPDATE_RESOURCE-V1',
    actionIntentDigest: digest,
    reason: 'Retain verified observation',
    targetRef: ref,
    expectedRevision: '1',
    signedReceipt: '0x0102',
  };
  expect(completeCiglAnalysisSchema.safeParse(complete).success).toBe(true);
  for (const change of [
    { targetRef: undefined },
    { expectedRevision: '2' },
    { signedReceipt: '0102' },
    { signedReceipt: '0x0' },
    { signedReceipt: `0x${'00'.repeat(2_097_153)}` },
    { analysis: { ready: true } },
    { verificationKey: 'forged' },
  ])
    expect(completeCiglAnalysisSchema.safeParse({ ...complete, ...change }).success).toBe(false);
});

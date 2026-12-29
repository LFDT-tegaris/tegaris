import { expect, it } from 'vitest';
import { constructorCiglResultSchema } from './constructor-result-contract.js';

const digest = 'ab'.repeat(32);
function result(factory?: 'Create' | 'Create2') {
  const preflight = {
    schemaVersion: factory
      ? 'PC-CONSTRUCTOR-CIGL-INSPECTION-2'
      : 'PC-CONSTRUCTOR-CIGL-INSPECTION-1',
    ...(factory ? { factoryMechanism: factory } : {}),
    selectionDigest: digest,
    profileDigest: digest,
    settingsDigest: digest,
    bindingDigest: digest,
    interactionPathDigest: digest,
    rootExecutionComplete: true,
    rootFrameCount: 1,
    rootCreationAttempts: factory ? 0 : 1,
    childCreationAttempts: factory ? 1 : 0,
    forbiddenInteractionAttempts: 0,
    opcodeSteps: 30,
    callTraceDigest: digest,
    opcodeTraceDigest: digest,
    runtimeCodeHash: Array(32).fill(1),
  };
  const expectation = {
    schemaVersion: factory
      ? 'PC-CONSTRUCTOR-CIGL-EXPECTATION-2'
      : 'PC-CONSTRUCTOR-CIGL-EXPECTATION-1',
    ...(factory ? { factoryMechanism: factory } : {}),
    publicationDigest: digest,
    publicationSourceDigest: digest,
    settingsDigest: digest,
    settingsSourceDigest: digest,
    profileDigest: digest,
    limits: { maxDepth: 2, maxFrames: 2, maxResponseBytes: 100000, timeoutMs: 30000 },
    preflight,
    preflightWitnessDigest: digest,
    anchorDigest: digest,
    requestDigest: digest,
    transactionHash: Array(32).fill(2),
  };
  return {
    schemaVersion: 'PC-CONSTRUCTOR-CIGL-RESULT-1',
    expectation,
    comparison: null,
    outcome: 'PREFLIGHT_ONLY',
  };
}

it('retains exact direct result bytes and admits separately versioned CREATE and CREATE2 evidence', () => {
  for (const mechanism of [undefined, 'Create', 'Create2'] as const) {
    const value = result(mechanism);
    expect(constructorCiglResultSchema.parse(value)).toEqual(value);
  }
});

it('rejects schema substitution, missing factory identity, extra children and insufficient budgets', () => {
  for (const change of ['version', 'mechanism', 'missing', 'extra', 'budget', 'unknown']) {
    const value = result('Create2');
    if (change === 'version')
      value.expectation.preflight.schemaVersion = 'PC-CONSTRUCTOR-CIGL-INSPECTION-1';
    if (change === 'mechanism') value.expectation.preflight.factoryMechanism = 'Create';
    if (change === 'missing') delete value.expectation.preflight.factoryMechanism;
    if (change === 'extra') value.expectation.preflight.childCreationAttempts = 2;
    if (change === 'budget') value.expectation.limits.maxFrames = 1;
    if (change === 'unknown') Object.assign(value.expectation.preflight, { discoveryFrames: [] });
    expect(constructorCiglResultSchema.safeParse(value).success).toBe(false);
  }
});

it('binds mined evidence to the same factory mechanism, selection, original context and runtime', () => {
  const value = result('Create2');
  const comparison = {
    schemaVersion: 'PC-CONSTRUCTOR-CIGL-COMPARISON-1',
    expectationDigest: digest,
    transactionHash: value.expectation.transactionHash,
    blockHash: digest,
    blockNumber: '10',
    expectedPathDigest: digest,
    mined: structuredClone(value.expectation.preflight),
  };
  const matched = { ...value, comparison, outcome: 'MATCHED' };
  expect(constructorCiglResultSchema.safeParse(matched).success).toBe(true);
  for (const field of ['factoryMechanism', 'bindingDigest', 'selectionDigest'] as const) {
    const wrong = structuredClone(matched);
    Object.assign(wrong.comparison.mined, {
      [field]: field === 'factoryMechanism' ? 'Create' : 'cd'.repeat(32),
    });
    expect(constructorCiglResultSchema.safeParse(wrong).success).toBe(false);
  }
});

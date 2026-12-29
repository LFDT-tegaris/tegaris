import { describe, expect, it } from 'vitest';

import {
  participantContractTypes,
  participantEvents,
  participantOperations,
  participantStates,
} from './catalog.js';

describe('participant contract catalog', () => {
  it('registers the participant contract types, states and events', () => {
    expect(participantContractTypes).toHaveLength(5);
    expect(Object.values(participantStates).flat()).toHaveLength(26);
    expect(participantEvents).toHaveLength(3);
  });

  it('requires step-up and maker-checker for participant mutations', () => {
    for (const operation of participantOperations) {
      expect(operation.webauthnStepUpRequired).toBe(true);
      expect(operation.makerCheckerRequired).toBe(true);
    }
  });
});

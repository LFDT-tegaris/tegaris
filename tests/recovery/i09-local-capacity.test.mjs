import assert from 'node:assert/strict';
import test from 'node:test';

import { classifyPressure } from './run-i09-local-capacity.mjs';

const envelope = {
  recoveryLow: 50,
  admissionHigh: 70,
  admissionCritical: 90,
  hardLimit: 100,
};

test('I09 capacity owner enforces every pressure transition and hard rejection', () => {
  assert.equal(classifyPressure(envelope, 0), 'RECOVERED');
  assert.equal(classifyPressure(envelope, 60), 'ADMITTED');
  assert.equal(classifyPressure(envelope, 70), 'HIGH_PRESSURE');
  assert.equal(classifyPressure(envelope, 90), 'CRITICAL_SHED');
  assert.equal(classifyPressure(envelope, 101), 'REJECTED_HARD_LIMIT');
  for (const [field, value] of [
    ['recoveryLow', 80],
    ['admissionHigh', 95],
    ['admissionCritical', 101],
    ['hardLimit', 80],
  ]) {
    const invalid = { ...envelope, [field]: value };
    assert.throws(() => classifyPressure(invalid, 1));
  }
});

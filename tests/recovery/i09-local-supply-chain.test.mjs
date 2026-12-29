import assert from 'node:assert/strict';
import test from 'node:test';

import { classifyInventory, classifyLicense } from './i09-license-classification.mjs';

const policy = {
  allowLicenseIdentifiers: ['Apache-2.0', 'MIT'],
  reviewLicenseIdentifiers: ['MPL-2.0', 'CC-BY-4.0'],
  unqualifiedLicenseIdentifiers: ['BlueOak-1.0.0'],
};

test('I09 local supply-chain admission classifies allow, review, and deny expressions fail-closed', () => {
  assert.equal(classifyLicense('MIT OR Apache-2.0', policy), 'ALLOW');
  assert.equal(classifyLicense('MPL-2.0', policy), 'REVIEW');
  assert.equal(classifyLicense('BlueOak-1.0.0', policy), 'UNQUALIFIED');
  assert.equal(classifyLicense('MIT OR LGPL-2.1-or-later', policy), 'ALLOW');
  assert.equal(classifyLicense('MIT AND GPL-3.0-only', policy), 'DENY');
  assert.deepEqual(
    classifyInventory({ 'MIT': [{ versions: [] }], 'CC-BY-4.0': [{ versions: [] }] }, policy),
    {
      findings: [
        { expression: 'CC-BY-4.0', packageCount: 1, disposition: 'REVIEW', components: [] },
        { expression: 'MIT', packageCount: 1, disposition: 'ALLOW', components: [] },
      ],
      localTechnicalStatus: 'PASS',
      releaseQualification: 'NOT_PROVEN_OPEN',
    },
  );
});

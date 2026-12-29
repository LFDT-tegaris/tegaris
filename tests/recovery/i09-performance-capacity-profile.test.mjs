import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
test('I09 performance and capacity keeps configuration proof separate from qualification claims', async () => {
  const profileBytes = await readFile(
    resolve(root, 'config/qualification/i09-local-performance-capacity-profile.json'),
    'utf8',
  );
  const profile = JSON.parse(profileBytes);
  assert.equal(profile.readiness, 'PROFILE_BOUND_MEASUREMENT_REQUIRED');
  assert.equal(profile.resourceEnvelopes.length, 8);
  assert.equal(profile.workloads.length, 6);
  assert.equal(profile.assuranceSeparation.qualification, 'NOT_PROVEN_OPEN');
  assert.equal(profile.assuranceSeparation.sla, 'NOT_PROVEN_OPEN');
});

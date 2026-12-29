import assert from 'node:assert/strict';
import { businessTransitionProfiles } from '../../../packages/security-kernel/src/business-transition/profiles.generated.js';

// Separate initial local-test trust for newly admitted profiles. Never extend
// the immutable grants on an old key or replace a retained signing selection.
export const rpcRetirementSigningWorkload = Object.freeze({
  principalId: '018f0000-0000-7000-8000-000000091194',
  credentialId: '018f0000-0000-7000-8000-000000091195',
  workloadId: '018f0000-0000-7000-8000-000000091196',
});

export const rpcRetirementSigningFamilies = Object.freeze([
  Object.freeze({
    family: 'local-v2',
    profileId: 'pc.control.evidence-deletion.local',
    profileVersion: 2,
  }),
  Object.freeze({
    family: 'batch-v2',
    profileId: 'pc.control.evidence-deletion.batch',
    profileVersion: 2,
  }),
  Object.freeze({
    family: 'projection-v3',
    profileId: 'pc.control.evidence-deletion.projection',
    profileVersion: 3,
  }),
]);
export function rpcRetirementSigningProfiles(family: unknown) {
  const binding = rpcRetirementSigningFamilies.find((item) => item.family === family);
  assert.ok(binding, 'Exact RPC retirement signing family required');
  const profiles = businessTransitionProfiles.filter(
    (profile) =>
      profile.profileId === binding.profileId && profile.profileVersion === binding.profileVersion,
  );
  assert.equal(profiles.length, 1, 'One canonical RPC retirement profile required');
  assert.ok(profiles[0]);
  assert.equal(profiles[0].aggregateType, 'evidence-deletion');
  return profiles;
}

export function verifyRetainedRpcRetirementSelection(family: unknown, rows: unknown) {
  const [profile] = rpcRetirementSigningProfiles(family);
  assert.ok(profile);
  assert.ok(Array.isArray(rows) && rows.length <= 1, 'No ambiguous retained signing selection');
  if (rows.length === 0) return false;
  const row = rows[0];
  assert.equal(row.profile_id, profile.profileId);
  assert.equal(row.profile_version, String(profile.profileVersion));
  assert.equal(row.state, 'ACTIVE');
  assert.ok(Buffer.isBuffer(row.profile_digest));
  assert.equal(`sha256:${row.profile_digest.toString('hex')}`, profile.profileDigest);
  return true;
}

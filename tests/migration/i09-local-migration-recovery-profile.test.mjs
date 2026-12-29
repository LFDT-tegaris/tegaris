import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const profilePath = resolve(
  root,
  'config/qualification/i09-local-migration-recovery-profile-v2.json',
);

const loadProfile = async () => JSON.parse(await readFile(profilePath, 'utf8'));

const validateProfile = (profile) => {
  assert.equal(profile.profileId, 'OPENPC-I09-LOCAL-MIGRATION-RECOVERY-V2');
  assert.deepEqual(
    profile.stores.find(({ id }) => id === 'valkey-optional'),
    {
      id: 'valkey-optional',
      storeClass: 'STORE-VALKEY-OPTIONAL',
      mechanism: 'RECREATE_EMPTY_WITH_AUTH_ALLKEYS_LFU_AND_NO_PERSISTENCE',
      authority: 'NON_AUTHORITATIVE_DISABLED_BY_DEFAULT',
    },
  );
  assert.equal(profile.environmentClass, 'ISOLATED_LOCAL_NON_PRODUCTION');
  assert.equal(profile.dataClassification, 'SYNTHETIC_FIXTURES_ONLY');
  assert.equal(profile.formalExternalQualification, 'NOT_PROVEN_OPEN');
  assert.deepEqual(profile.migrationProfiles.admitted, ['MIG-GREENFIELD-V1', 'MIG-PREDECESSOR-V1']);
  assert.equal(
    profile.migrationProfiles.unknownProfileBehavior,
    'REJECT_BEFORE_DATABASE_OR_RESTORE_SIDE_EFFECT',
  );
  assert.deepEqual(profile.prohibited, [
    'PRODUCTION_DEPLOYMENT',
    'LIVE_MIGRATION',
    'ACTIVATION',
    'PROMOTION',
    'EXTERNAL_ACCEPTANCE',
    'REAL_SECRETS',
    'CUSTOMER_DATA',
  ]);
  assert.equal(profile.stores[0].migrationOwner, 'DRIZZLE_SCHEMA_AND_GENERATED_SQL_METADATA_ONLY');
  assert.deepEqual(profile.stores[0].forbidden, [
    'HAND_AUTHORED_CONTROL_STORE_SQL',
    'LIVE_MIGRATION',
  ]);
  assert.equal(profile.stores.length, 8);
  for (const store of profile.stores.filter(({ migrationOwner }) => migrationOwner)) {
    if (store.id === 'control') continue;
    assert.equal(store.migrationOwner, 'SQLX_SQL_FIRST');
    assert.ok(store.migrationFiles.length > 0);
  }
};

test('I09 local migration-recovery profile binds current SQLx artifacts and rejects production claims', async () => {
  const profile = await loadProfile();
  validateProfile(profile);

  for (const store of profile.stores.filter(({ migrationFiles }) => migrationFiles)) {
    for (const migration of store.migrationFiles) {
      const bytes = await readFile(resolve(root, migration.path));
      assert.equal(createHash('sha256').update(bytes).digest('hex'), migration.sha256);
    }
  }
});

test('I09 local migration-recovery profile rejects an unknown profile or any claim promotion', async () => {
  const profile = await loadProfile();
  const invalidProfile = structuredClone(profile);
  invalidProfile.migrationProfiles.admitted.push('MIG-UNKNOWN-V1');
  assert.throws(() => validateProfile(invalidProfile));

  const invalidClaim = structuredClone(profile);
  invalidClaim.formalExternalQualification = 'PROVEN';
  assert.throws(() => validateProfile(invalidClaim));
});

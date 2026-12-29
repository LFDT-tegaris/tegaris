import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { mkdtemp, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import test from 'node:test';

import { authenticateProfile, canonicalize, sha256 } from './i09-profile-auth.mjs';

const root = resolve(import.meta.dirname, '../..');
const cases = [
  ['config/qualification/i09-local-migration-recovery-profile.json', 'I09_MIGRATION_RECOVERY'],
  ['config/qualification/i09-local-performance-capacity-profile.json', 'I09_PERFORMANCE_CAPACITY'],
  ['config/qualification/i09-local-migration-recovery-profile-v2.json', 'I09_MIGRATION_RECOVERY'],
];

test('I09 authenticates every exact-purpose local profile before consumption', async () => {
  for (const [profilePath, expectedPurpose] of cases) {
    const authenticated = await authenticateProfile({
      repositoryRoot: root,
      profilePath,
      expectedPurpose,
    });
    assert.equal(authenticated.receipt.purpose, expectedPurpose);
    assert.match(authenticated.registrySha256, /^[a-f0-9]{64}$/);
  }
});

test('I09 V2 changes only the intended local profile identity and eviction mechanism', async () => {
  const legacy = await authenticateProfile({
    repositoryRoot: root,
    profilePath: cases[0][0],
    expectedPurpose: cases[0][1],
  });
  const current = await authenticateProfile({
    repositoryRoot: root,
    profilePath: cases[2][0],
    expectedPurpose: cases[2][1],
  });
  assert.equal(legacy.profile.profileId, 'OPENPC-I09-LOCAL-MIGRATION-RECOVERY-V1');
  assert.equal(current.profile.profileId, 'OPENPC-I09-LOCAL-MIGRATION-RECOVERY-V2');
  assert.equal(
    legacy.profile.stores.find(({ id }) => id === 'valkey-optional').mechanism,
    'RECREATE_EMPTY_WITH_AUTH_NOEVICTION_AND_NO_PERSISTENCE',
  );
  const expected = structuredClone(legacy.profile);
  expected.profileId = 'OPENPC-I09-LOCAL-MIGRATION-RECOVERY-V2';
  expected.stores.find(({ id }) => id === 'valkey-optional').mechanism =
    'RECREATE_EMPTY_WITH_AUTH_ALLKEYS_LFU_AND_NO_PERSISTENCE';
  assert.deepEqual(current.profile, expected);
});

test('I09 V2 rejects legacy substitution, unknown signer versions, wrong purposes and signed mechanism changes', async (context) => {
  const fixtureRoot = await mkdtemp(
    resolve(process.env.OPENPC_PNC_TMP_ROOT ?? tmpdir(), 'openpc-i09-v2-auth-'),
  );
  context.after(async () =>
    (await import('node:fs/promises')).rm(fixtureRoot, { recursive: true }),
  );
  const profilePath = cases[2][0];
  const registryPath = 'config/qualification/i09-local-profile-signature-registry-v2.json';
  const validProfile = await readFile(resolve(root, profilePath));
  const validRegistry = JSON.parse(await readFile(resolve(root, registryPath), 'utf8'));
  await mkdir(dirname(resolve(fixtureRoot, profilePath)), { recursive: true });
  const authenticate = () =>
    authenticateProfile({
      repositoryRoot: fixtureRoot,
      profilePath,
      expectedPurpose: 'I09_MIGRATION_RECOVERY',
    });
  await writeFile(resolve(fixtureRoot, profilePath), validProfile);
  for (const mutate of [
    (value) => {
      value.profileId = 'OPENPC-I09-LOCAL-PROFILE-SIGNER-1';
    },
    (value) => {
      value.profileId = 'OPENPC-I09-LOCAL-PROFILE-SIGNER-3';
    },
    (value) => {
      value.receipts[0].purpose = 'I09_PERFORMANCE_CAPACITY';
    },
    (value) => {
      value.receipts[0].path = cases[0][0];
    },
    (value) => {
      value.receipts.push(value.receipts[0]);
    },
    (value) => {
      value.receipts[0].signatureBase64 = 'AA==';
    },
  ]) {
    const changed = structuredClone(validRegistry);
    mutate(changed);
    await writeFile(resolve(fixtureRoot, registryPath), JSON.stringify(changed));
    await assert.rejects(authenticate());
  }
  await writeFile(resolve(fixtureRoot, registryPath), JSON.stringify(validRegistry));
  await writeFile(resolve(fixtureRoot, profilePath), await readFile(resolve(root, cases[0][0])));
  await assert.rejects(authenticate());

  // Even a valid local technical signature cannot turn a V1 mechanism into V2.
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  for (const mutate of [
    (value) => {
      value.profileId = 'OPENPC-I09-LOCAL-MIGRATION-RECOVERY-V1';
    },
    (value) => {
      value.stores.find(({ id }) => id === 'valkey-optional').mechanism =
        'RECREATE_EMPTY_WITH_AUTH_NOEVICTION_AND_NO_PERSISTENCE';
    },
    (value) => {
      value.stores.find(({ id }) => id === 'valkey-optional').authority = 'AUTHORITATIVE';
    },
  ]) {
    const profile = JSON.parse(validProfile);
    mutate(profile);
    const bytes = Buffer.from(JSON.stringify(profile));
    const registry = structuredClone(validRegistry);
    registry.publicKeyJwk = publicKey.export({ format: 'jwk' });
    const receipt = registry.receipts[0];
    receipt.sha256 = sha256(bytes);
    delete receipt.signatureBase64;
    receipt.signatureBase64 = sign(
      'sha256',
      Buffer.from(canonicalize(receipt)),
      privateKey,
    ).toString('base64');
    await writeFile(resolve(fixtureRoot, profilePath), bytes);
    await writeFile(resolve(fixtureRoot, registryPath), JSON.stringify(registry));
    await assert.rejects(authenticate(), /version or Valkey mechanism/u);
  }
});

test('I09 rejects forged, incomplete, wrong-purpose, and path-confused profiles', async (context) => {
  const fixtureRoot = await mkdtemp(resolve(tmpdir(), 'openpc-i09-profile-auth-'));
  context.after(async () =>
    (await import('node:fs/promises')).rm(fixtureRoot, { recursive: true }),
  );
  const registryPath = 'config/qualification/i09-local-profile-signature-registry.json';
  const profilePath = cases[0][0];
  for (const path of [registryPath, profilePath]) {
    const target = resolve(fixtureRoot, path);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, await readFile(resolve(root, path)));
  }
  const valid = JSON.parse(await readFile(resolve(fixtureRoot, profilePath), 'utf8'));
  for (const mutate of [
    (value) => value.restoreInvariants.splice(0),
    (value) => value.restoreInvariants.push(value.restoreInvariants[0]),
    (value) => (value.formalExternalQualification = 'PROVEN'),
  ]) {
    const changed = structuredClone(valid);
    mutate(changed);
    await writeFile(resolve(fixtureRoot, profilePath), `${JSON.stringify(changed)}\n`);
    await assert.rejects(
      authenticateProfile({
        repositoryRoot: fixtureRoot,
        profilePath,
        expectedPurpose: cases[0][1],
      }),
    );
  }
  await writeFile(resolve(fixtureRoot, profilePath), await readFile(resolve(root, profilePath)));
  await assert.rejects(
    authenticateProfile({
      repositoryRoot: fixtureRoot,
      profilePath,
      expectedPurpose: 'I09_PERFORMANCE_CAPACITY',
    }),
  );
  await assert.rejects(
    authenticateProfile({
      repositoryRoot: fixtureRoot,
      profilePath: `../${profilePath}`,
      expectedPurpose: cases[0][1],
    }),
  );
});

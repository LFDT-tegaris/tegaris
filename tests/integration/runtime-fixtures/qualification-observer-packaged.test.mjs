import { resolve } from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readQualificationObserverFile } from '../../../services/identity-service/src/domain/qualification-observer-client.ts';
import {
  qualificationObserverPackagedCases,
  qualificationObserverPackagedInputSchema,
  runQualificationObserverPackagedCase,
} from './qualification-observer-packaged.mjs';
test('packaged observation dispatch requires nine explicit normal-process cases', () => {
  assert.equal(qualificationObserverPackagedCases.length, 9);
  assert.equal(new Set(qualificationObserverPackagedCases).size, 9);
  assert.equal(
    qualificationObserverPackagedInputSchema.safeParse({ qualified: true, nativeProcess: true })
      .success,
    false,
  );
});
function preparedInput() {
  const id = (n) => `018f0000-0000-7000-8000-${String(n).padStart(12, '0')}`;
  const root = resolve(import.meta.dirname, '../../../../Agents/tmp/observer-contract');
  const digest = 'sha256:' + 'a'.repeat(64);
  return {
    schemaVersion: 1,
    caseName: 'positive-root-restart',
    root,
    ownerToken: 'a'.repeat(64),
    project: 'openpc-local-e2e-' + 'a'.repeat(12),
    hostBundle: root + '/host.mjs',
    hostInputFile: root + '/input',
    adminConnectionFile: root + '/admin',
    actors: [0, 1].map((n) => ({
      containerId: String(n + 1).repeat(64),
      imageId: digest,
      clientInputFile: root + '/client-' + n + '/input',
      clientCertificateFile: root + '/client-' + n + '/cert',
      clientPrivateKeyFile: root + '/client-' + n + '/key',
      initialPins: {
        schemaVersion: 1,
        installationId: id(n + 1),
        participantId: id(3),
        privacyDomainId: id(4),
        environmentId: 'test-observer',
        operationsInstallationDigest: digest,
        peer: {
          principalId: id(n + 5),
          credentialId: id(n + 7),
          participantEpoch: '1',
          principalEpoch: '1',
          credentialEpoch: '1',
          workloadId: 'urn:workload:' + n,
          keyDigest: digest,
          certificateDigest: digest,
        },
        daemonId: 'test-daemon',
        engineEndpoint: 'unix:///var/run/docker.sock',
        expectedUid: 1000,
        executable: '/usr/local/bin/node',
        argv: ['/app/server.mjs'],
        memoryBytes: 268435456,
        nanoCpus: 500000000,
        pidsLimit: 32,
        mounts: [],
        tmpfsTargets: [],
        separatedFrom: [id(2 - n)],
      },
    })),
  };
}
test('prepared normal-process inputs reject budget, program, credential and scope substitution before runtime', () => {
  const valid = preparedInput();
  for (const caseName of qualificationObserverPackagedCases)
    assert.ok(qualificationObserverPackagedInputSchema.parse({ ...valid, caseName }));
  for (const change of [
    (v) => {
      v.actors[0].initialPins.memoryBytes = 8589934592;
    },
    (v) => {
      v.actors[0].initialPins.nanoCpus = 2000000000;
    },
    (v) => {
      v.actors[0].initialPins.argv = ['-e', 'pretend subject'];
    },
    (v) => {
      v.actors[0].initialPins.privacyDomainId = v.actors[0].initialPins.installationId;
    },
    (v) => {
      v.actors[0].initialPins.peer.credentialId = v.actors[1].initialPins.peer.credentialId;
    },
    (v) => {
      v.actors[0].clientPrivateKeyFile = v.actors[1].clientPrivateKeyFile;
    },
    (v) => {
      v.actors[0].initialPins.separatedFrom = [];
    },
    (v) => {
      v.actors[0].nativeReady = true;
    },
  ]) {
    const changed = structuredClone(valid);
    change(changed);
    assert.equal(qualificationObserverPackagedInputSchema.safeParse(changed).success, false);
  }
});
for (const caseName of qualificationObserverPackagedCases)
  test(
    'RUNTIME: packaged qualification observer ' + caseName,
    { skip: !process.env.OPENPC_QUALIFICATION_OBSERVER_CASES_FILE, timeout: 240000 },
    async () => {
      const cases = JSON.parse(
        (
          await readQualificationObserverFile(
            process.env.OPENPC_QUALIFICATION_OBSERVER_CASES_FILE,
            65536,
          )
        ).toString('utf8'),
      );
      assert.ok(Array.isArray(cases));
      const selected = cases.filter((v) => v.caseName === caseName);
      assert.equal(selected.length, 1);
      assert.deepEqual(await runQualificationObserverPackagedCase(selected[0]), {
        caseName,
        result: 'PASS',
        claim: 'PACKAGED_NATIVE_OBSERVATION_ONLY',
      });
    },
  );

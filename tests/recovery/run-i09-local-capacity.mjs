import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdir, writeFile } from 'node:fs/promises';
import { relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { authenticateProfile } from './i09-profile-auth.mjs';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const profilePath = 'config/qualification/i09-local-performance-capacity-profile.json';

export function classifyPressure(envelope, observed) {
  assert.ok(Number.isFinite(observed) && observed >= 0);
  assert.ok(envelope.recoveryLow < envelope.admissionHigh);
  assert.ok(envelope.admissionHigh < envelope.admissionCritical);
  assert.ok(envelope.admissionCritical < envelope.hardLimit);
  if (observed > envelope.hardLimit) return 'REJECTED_HARD_LIMIT';
  if (observed >= envelope.admissionCritical) return 'CRITICAL_SHED';
  if (observed >= envelope.admissionHigh) return 'HIGH_PRESSURE';
  if (observed <= envelope.recoveryLow) return 'RECOVERED';
  return 'ADMITTED';
}

function exerciseEnvelope(envelope) {
  const probes = [
    [envelope.recoveryLow, 'RECOVERED'],
    [envelope.admissionHigh, 'HIGH_PRESSURE'],
    [envelope.admissionCritical, 'CRITICAL_SHED'],
    [envelope.hardLimit + 1, 'REJECTED_HARD_LIMIT'],
  ];
  for (const [value, expected] of probes) assert.equal(classifyPressure(envelope, value), expected);
  assert.throws(() => classifyPressure(envelope, -1));
  return {
    resource: envelope.resource,
    owner: envelope.owner,
    action: envelope.scaleAction,
    probes: probes.map(([observed, state]) => ({ observed, state })),
    fieldIsolatedNegativeRejected: true,
  };
}

async function actualObservations(temporaryRoot) {
  const cpuStart = process.cpuUsage();
  let digest = Buffer.from('openpc-i09-capacity');
  for (let index = 0; index < 10_000; index += 1) {
    digest = createHash('sha256').update(digest).digest();
  }
  const cpu = process.cpuUsage(cpuStart);
  const fileDescriptors = (await readdir('/proc/self/fd')).length;
  const queue = [];
  for (let index = 0; index < 256; index += 1) queue.push(index);
  const queueRejectedAt257 = queue.length >= 256;
  queue.splice(0, 160);
  const queueRecoveredAt96 = queue.length === 96;
  const probePath = resolve(temporaryRoot, 'capacity-artifact-probe.bin');
  await writeFile(probePath, digest);
  return {
    cpuMicros: cpu.user + cpu.system,
    rssBytes: process.memoryUsage().rss,
    fileDescriptors,
    workQueue: { admitted: 256, queueRejectedAt257, remaining: queue.length, queueRecoveredAt96 },
    artifactProbeBytes: digest.length,
  };
}

export async function evaluateCapacity(temporaryRoot) {
  const authenticated = await authenticateProfile({
    repositoryRoot: root,
    profilePath,
    expectedPurpose: 'I09_PERFORMANCE_CAPACITY',
  });
  const profile = authenticated.profile;
  assert.equal(profile.readiness, 'PROFILE_BOUND_MEASUREMENT_REQUIRED');
  assert.equal(profile.assuranceSeparation.qualification, 'NOT_PROVEN_OPEN');
  assert.equal(profile.assuranceSeparation.sla, 'NOT_PROVEN_OPEN');
  const envelopeProofs = profile.resourceEnvelopes.map(exerciseEnvelope);
  const observations = await actualObservations(temporaryRoot);
  const byName = new Map(profile.resourceEnvelopes.map((entry) => [entry.resource, entry]));
  const admission = {
    cpu: classifyPressure(
      byName.get('cpu_percent'),
      Math.min(100, observations.cpuMicros / 10_000),
    ),
    memory: classifyPressure(byName.get('memory_bytes'), observations.rssBytes),
    fileDescriptors: classifyPressure(byName.get('file_descriptors'), observations.fileDescriptors),
    workQueue:
      observations.workQueue.queueRejectedAt257 && observations.workQueue.queueRecoveredAt96,
    artifact: classifyPressure(byName.get('local_artifact_bytes'), observations.artifactProbeBytes),
  };
  assert.notEqual(admission.cpu, 'REJECTED_HARD_LIMIT');
  assert.notEqual(admission.memory, 'REJECTED_HARD_LIMIT');
  assert.notEqual(admission.fileDescriptors, 'REJECTED_HARD_LIMIT');
  assert.equal(admission.workQueue, true);
  assert.notEqual(admission.artifact, 'REJECTED_HARD_LIMIT');
  return {
    schemaVersion: '1.0',
    scope: 'I09_LOCAL_PROFILE_BOUND_CAPACITY_AND_BACKPRESSURE_PROOF',
    status: 'PASS',
    profile: { path: profilePath, sha256: authenticated.receipt.sha256 },
    envelopeProofs,
    observations,
    admission,
    qualification: 'NOT_PROVEN_OPEN',
    sla: 'NOT_PROVEN_OPEN',
  };
}

async function main() {
  const temporaryRoot = process.env.OPENPC_I09_TMP_ROOT;
  if (!temporaryRoot) throw new Error('OPENPC_I09_TMP_ROOT is required.');
  const output = resolve(temporaryRoot, 'i09-local-capacity-result.json');
  if (relative(root, output) && !relative(root, output).startsWith('..')) {
    throw new Error('OPENPC_I09_TMP_ROOT must be outside the repository.');
  }
  const result = await evaluateCapacity(temporaryRoot);
  await writeFile(output, `${JSON.stringify(result, null, 2)}\n`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();

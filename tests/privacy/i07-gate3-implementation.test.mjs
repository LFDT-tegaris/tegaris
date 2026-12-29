import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  canonicalAtomicCaseDigest,
  canonicalAtomicCases,
  computedAtomicCaseDigest,
  validateCanonicalAtomicCases,
  validateCanonicalRegistryCandidate,
  validateCompletedAtomicCases,
  validateGate3Actuals,
  validateGate3AtomicResult,
} from './i07-gate3-denominator.mjs';

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const bytes = (path) => readFileSync(join(repositoryRoot, path));
const read = (path) => bytes(path).toString('utf8');
const clone = (value) => structuredClone(value);

const exactActuals = () =>
  canonicalAtomicCases.map(({ id, expected }) => ({ id, ...clone(expected) }));
const exactCompleted = () =>
  canonicalAtomicCases.map(({ id }) => ({ id, digest: canonicalAtomicCaseDigest }));

describe('I07 Gate 3 canonical atomic registry', () => {
  it('accepts only the fixed exact registry bytes and digest', () => {
    assert.equal(canonicalAtomicCases.length, 146);
    assert.equal(computedAtomicCaseDigest, canonicalAtomicCaseDigest);
    assert.deepEqual(validateCanonicalAtomicCases(), {
      cases: 146,
      digest: canonicalAtomicCaseDigest,
    });
    assert.equal(
      validateCanonicalRegistryCandidate(canonicalAtomicCases),
      canonicalAtomicCaseDigest,
    );
    assert.deepEqual(validateGate3Actuals(exactActuals()), {
      cases: 146,
      passed: 146,
      digest: canonicalAtomicCaseDigest,
    });
  });

  it('rejects every registry and expected-result field class', () => {
    for (const field of [
      'id',
      'title',
      'requirement',
      'requirementSource',
      'requirementHash',
      'implementationPlanHash',
      'disposition',
      'ownerInput',
      'constructor',
      'validator',
      'consumer',
      'retainedFact',
    ]) {
      const mutated = clone(canonicalAtomicCases);
      mutated[0][field] = `${mutated[0][field]}-forged`;
      assert.throws(() => validateCanonicalRegistryCandidate(mutated), /differs/);
    }
    for (const field of Object.keys(canonicalAtomicCases[0].expected)) {
      const mutated = clone(canonicalAtomicCases);
      mutated[0].expected[field] = 'FORGED';
      assert.throws(() => validateCanonicalRegistryCandidate(mutated), /differs/);
    }
    const visitLeaves = (value, path = [], leaves = []) => {
      if (value && typeof value === 'object') {
        for (const [key, nested] of Object.entries(value))
          visitLeaves(nested, [...path, key], leaves);
      } else leaves.push(path);
      return leaves;
    };
    for (const [caseIndex, atomicCase] of canonicalAtomicCases.entries()) {
      for (const path of visitLeaves(atomicCase.expected)) {
        const mutated = clone(canonicalAtomicCases);
        let owner = mutated[caseIndex].expected;
        for (const key of path.slice(0, -1)) owner = owner[key];
        const key = path.at(-1);
        owner[key] = typeof owner[key] === 'number' ? owner[key] + 1 : `${owner[key]}-forged`;
        assert.throws(() => validateCanonicalRegistryCandidate(mutated), /differs/);
      }
    }
  });

  it('rejects the supervisor forgery even when its result matches its forged row', () => {
    const forged = clone(canonicalAtomicCases);
    const tlsIndex = forged.findIndex(
      ({ requirement }) => requirement === 'G3-17_EXACT_CLIENT_DER',
    );
    Object.assign(forged[tlsIndex], {
      id: 'B04-FORGED-TLS',
      title: 'accepts same-CN different-key certificate',
      requirement: 'forged requirement',
      ownerInput: 'caller-controlled certificate name',
      validator: 'common-name comparison',
    });
    forged[tlsIndex].expected.calls = [{ forged: true }];
    assert.throws(() => validateCanonicalRegistryCandidate(forged), /differs/);
    assert.throws(() =>
      validateGate3AtomicResult(
        canonicalAtomicCases[tlsIndex].id,
        clone(forged[tlsIndex].expected),
      ),
    );
  });

  it('rejects skipped, duplicated, reordered, renamed, and mutated actuals', () => {
    const complete = exactActuals();
    const reordered = [...complete];
    [reordered[0], reordered[1]] = [reordered[1], reordered[0]];
    for (const mutation of [
      complete.slice(1),
      [...complete, complete[0]],
      complete.map((actual, index) => (index === 0 ? { ...actual, title: 'forged' } : actual)),
      complete.map((actual, index) =>
        index === 0 ? { ...actual, retries: actual.retries + 1 } : actual,
      ),
      complete.map((actual, index) =>
        index === 0 ? { ...actual, cleanup: { ...actual.cleanup, sockets: 1 } } : actual,
      ),
      reordered,
    ])
      assert.throws(() => validateGate3Actuals(mutation));
  });

  it('rejects altered final completion identities, count, digest, and order', () => {
    const completed = exactCompleted();
    assert.deepEqual(validateCompletedAtomicCases(completed), {
      cases: 146,
      digest: canonicalAtomicCaseDigest,
    });
    for (const mutation of [
      completed.slice(1),
      [...completed, completed[0]],
      completed.map((entry, index) => (index === 0 ? { ...entry, id: 'B04-FORGED' } : entry)),
      completed.map((entry, index) =>
        index === 0 ? { ...entry, digest: 'sha256:forged' } : entry,
      ),
      [completed[1], completed[0], ...completed.slice(2)],
    ])
      assert.throws(() => validateCompletedAtomicCases(mutation));
  });

  it('proves there is no pending-delivery runtime owner or browser Explorer transport', () => {
    const product = [
      'services/control-api/src/privacy-explorer/index.ts',
      'services/control-api/src/privacy-explorer/http-admission.ts',
      'services/control-api/src/privacy-explorer/http-delivery.ts',
      'services/control-api/src/privacy-explorer/http-consumer.ts',
      'packages/api-client/src/privacy-explorer.ts',
    ]
      .map(read)
      .join('\n');
    assert.doesNotMatch(
      product,
      /SafePendingScope|pendingCount|oldestPendingAge|pending[-_ ](?:enqueue|admin|query|retry|reconcile|backfill|reorg)/i,
    );
    assert.doesNotMatch(
      read('packages/api-client/src/privacy-explorer.ts'),
      /projection:read|evidence:verify|providerUrl|explorerOrigin/,
    );
  });
});

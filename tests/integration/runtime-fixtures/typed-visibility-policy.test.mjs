import assert from 'node:assert/strict';
import test from 'node:test';
import { assertRequestEvidence } from './visibility-response.mjs';

import { canonicalJson, pcCbor1 } from '../../../services/module-registry/src/domain/digest.ts';
import { stateReadSourceCustody, visibilityReadAssignment } from './typed-visibility-policy.mjs';

const sourceDigest = 'sha256:1d8bfe42b8303a6bb90237f881fefa63498ca0a662c9494b55c3d66a32db3b12';
const readMethod = {
  rpcMethodPolicyDigest: 'sha256:65b7cb209b468c126f6587d71e14ef55a29d91b38139a1aba91cd3ead0ea54bf',
};
const sourcePolicy = {
  schemaVersion: '1.0.0',
  participantId: '018f0000-0000-7000-8000-000000000101',
  privacyDomainId: '018f0000-0000-7000-8000-000000000201',
  rules: ['eth_call', 'eth_getBlockByNumber(false)'].map((method) => ({
    method,
    effect: 'ALLOW',
    requiredRoles: ['urn:openpc:role:018f0000-0000-7000-8000-000000000801'],
  })),
};
const source = {
  semanticDocument: {
    rpcPolicies: [sourcePolicy],
    indexerPolicies: [{ indexerProfileId: 'source', rpcPolicyDigest: sourceDigest }],
  },
};

test('anchored state-read preserves both source and contract-read RPC policy digests', () => {
  const custody = stateReadSourceCustody(source, readMethod);
  assert.deepEqual(
    custody.rpcPolicies.map((policy) => `sha256:${pcCbor1(policy).digest.toString('hex')}`).sort(),
    [
      sourceDigest,
      readMethod.rpcMethodPolicyDigest,
      `sha256:${pcCbor1({
        schemaVersion: '1.0.0',
        participantId: sourcePolicy.participantId,
        privacyDomainId: sourcePolicy.privacyDomainId,
        rules: ['eth_getLogs', 'eth_getTransactionByHash', 'eth_getTransactionReceipt'].map(
          (method) => ({
            method,
            effect: 'ALLOW',
            requiredRoles: sourcePolicy.rules[0].requiredRoles,
          }),
        ),
      }).digest.toString('hex')}`,
    ].sort(),
  );
  assert.deepEqual(custody.indexerPolicies, source.semanticDocument.indexerPolicies);
  const canonical = custody.rpcPolicies.map(canonicalJson);
  assert.deepEqual(canonical, [...canonical].sort());
  const repeated = stateReadSourceCustody(
    {
      semanticDocument: {
        ...custody,
        rpcPolicies: [...custody.rpcPolicies].reverse().concat(sourcePolicy),
      },
    },
    readMethod,
  );
  assert.deepEqual(repeated, custody);
  assert.equal(
    repeated.rpcPolicies.length,
    3,
    'deny-to-browser preparation must not duplicate response-family RPC policies',
  );
  custody.rpcPolicies.find((policy) => policy.rules.length === 2).rules[0].method = 'mutated';
  custody.indexerPolicies[0].rpcPolicyDigest = 'mutated';
  assert.equal(sourcePolicy.rules[0].method, 'eth_call');
  assert.equal(source.semanticDocument.indexerPolicies[0].rpcPolicyDigest, sourceDigest);
});

test('anchored state-read rejects a mismatched or missing configured RPC policy digest', () => {
  for (const invalid of [undefined, {}, { rpcMethodPolicyDigest: sourceDigest }]) {
    assert.throws(
      () => stateReadSourceCustody(source, invalid),
      /must match the configured contract-read digest/,
    );
  }
});

test('anchored state-read rejects a policy without source custody', () => {
  assert.throws(() =>
    stateReadSourceCustody({ semanticDocument: { rpcPolicies: [] } }, readMethod),
  );
  assert.throws(() =>
    stateReadSourceCustody({ semanticDocument: { indexerPolicies: [] } }, readMethod),
  );
});

test('visibility RPC grant binds the contract resource independently of invocation and source authority', () => {
  const id = '018f0000-0000-7000-8000-000000000901';
  const grant = visibilityReadAssignment(
    { runtimeBindingId: `urn:openpc:resource:${id}` },
    Date.UTC(2026, 8, 21),
  );
  assert.equal(grant.assignmentId, id);
  assert.deepEqual(grant.resourceIds, [id]);
  assert.deepEqual(grant.actionIntentIds, ['ACT-RUNTIME_READ_RPC-V1']);
  assert.deepEqual(grant.capabilityIds, []);
  assert.deepEqual(grant.riskClasses, ['LOW']);
  assert.equal(grant.onwardDelegationDepth, 0);
  for (const runtimeBindingId of ['*', id, 'urn:openpc:resource:*'])
    assert.throws(() => visibilityReadAssignment({ runtimeBindingId }));
});

test('visibility response evidence isolates current requests and preserves historical releases', () => {
  const oldRelease = { trace_id: 'old', status: { Released: { response_digest: 'same-bytes' } } };
  const prior = { records: { old: oldRelease } };
  const forward = { trace_id: 'new', status: { Committed: { effect: 'ALLOW_FORWARD' } } };
  const denied = { records: { ...prior.records, new: forward } };
  assertRequestEvidence(prior, denied, { forwarded: true, traceId: 'new' });
  const current = { records: { ...prior.records, new: { ...oldRelease, trace_id: 'new' } } };
  assertRequestEvidence(prior, current, { responseDigest: 'same-bytes' });
  assert.throws(() => assertRequestEvidence(prior, prior, { responseDigest: 'same-bytes' }));
  assert.throws(() => assertRequestEvidence(prior, current, { forwarded: true }));
  assert.throws(() => assertRequestEvidence(prior, denied, { forwarded: true, traceId: 'old' }));
  assert.throws(() =>
    assertRequestEvidence(prior, { records: { new: forward } }, { forwarded: true }),
  );
  assert.throws(() =>
    assertRequestEvidence(
      prior,
      {
        records: { ...current.records, duplicate: current.records.new },
      },
      { responseDigest: 'same-bytes' },
    ),
  );
});

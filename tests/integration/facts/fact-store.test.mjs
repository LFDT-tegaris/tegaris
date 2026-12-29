import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parseConfigurationJson } from '../../../scripts/operations/installation-config-inputs.mjs';

test('I05 Gate3 verifier observes the real signed FactStore lifecycle and durable guards', () => {
  const result = spawnSync('tests/integration/facts/run-postgres18-gate3-proof.sh', [], {
    timeout: 180_000,
    maxBuffer: 32 * 1024 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  assert.equal(result.status, 0);
  assert.equal(result.stderr.length, 0);
  const output = new TextDecoder('utf-8', { fatal: true }).decode(result.stdout);
  const lines = output.split('\n').filter((line) => line.startsWith('LIVE_FACT_STORE_PROOF|'));
  assert.equal(lines.length, 1);
  const proof = parseConfigurationJson(
    Buffer.from(lines[0].slice('LIVE_FACT_STORE_PROOF|'.length)),
  );
  assert.equal(proof.proofId, 'OPENPC-I05-GATE3-R1-LIVE-FACT-STORE');
  assert.equal(proof.operationOwner, 'openpc_fact_service::FactStore');
  assert.equal(proof.admission, 'ADMITTED_NOT_READY');
  assert.equal(proof.idempotentReplay, 'IDEMPOTENT_REPLAY');
  for (const observation of [
    'readinessBeforeFinalizationRejected',
    'wrongFinalityAnchorRejected',
    'finalizationObserved',
    'signedShardReadyObserved',
    'replacementBeforeInvalidationRejected',
    'sameGenerationRejected',
    'incompleteReplacementRejected',
    'staleReplacementRejected',
    'nonfinalReplacementRejected',
    'replacementSignedShardReadyObserved',
  ]) {
    assert.equal(proof[observation], true, observation);
  }
  assert.equal(proof.replacement, 'REPLACEMENT_FINALIZED');
  assert.deepEqual(proof.snapshot, {
    inboxCount: 2,
    factCount: 2,
    lineageCount: 2,
    evidenceCount: 2,
    outboxCount: 2,
    invalidationCount: 1,
    readyGenerationCount: 1,
    signedFactCount: 2,
    schemaBoundCount: 2,
    predecessorState: 'SUPERSEDED',
    replacementState: 'FINALIZED',
    replacementLink: 'candidate-2',
  });
  assert.equal(proof.privateKeyPersisted, false);
  assert.equal(proof.productionClaim, 'NOT_PROVEN_OPEN');
  assert.match(
    output,
    /I05_GATE3_DATABASE_GUARDS\|PASS\|FTR010_TERMINAL\|RUNTIME_NO_DML\|FIXED_SEARCH_PATH\|RLS\|SIGNED_FACT\|SIGNED_SHARD\|PURPOSE_CAPABILITY\|REPLAY\|REBIND\|SECRET_CUSTODY/u,
  );
  assert.match(output, /CONCURRENT_CAPABILITY_PROOF\|PASS\|ONE_COMMIT_ONE_REPLAY_REJECTION/u);
  assert.match(
    output,
    /RUNTIME_CAPABILITY_HARNESS\|PASS\|PARAMETERIZED_ONE_SHOT_REPLAY_REBIND_GUC_ABSENCE/u,
  );
  assert.match(output, /POSTGRES_IMAGE\|postgres:18\.6\|sha256:[0-9a-f]{64}/u);
  const first = '0001_fact_bridge_integrity.sql';
  const digest = createHash('sha256')
    .update(readFileSync(`migrations/postgres/${first}`))
    .digest('hex');
  assert.ok(output.split('\n').includes(`MIGRATION|${first}|${digest}`));
});

test('I05 Gate3 fixture enumerates the reviewed schema, signing, lifecycle, SQL and proof negatives', () => {
  const fixture = parseConfigurationJson(
    readFileSync('tests/fixtures/facts/i05-gate3-admission-cases.json'),
  );
  assert.equal(fixture.classification, 'DETERMINISTIC_LOCAL_NON_PRODUCTION_NO_REAL_DATA');
  assert.deepEqual(fixture.positive, [
    'EXACT_SCHEMA_TUPLE_PC_CBOR_COSE_SIGNED_ADMISSION',
    'SAME_DIGEST_IDEMPOTENT_REPLAY',
    'FINALIZE_THEN_SIGNED_SHARD_READY',
    'INVALIDATE_THEN_COMPLETE_FRESH_FINALIZED_DISTINCT_REPLACEMENT',
    'PURPOSE_BOUND_CAPABILITY_ALL_REAL_FACTSTORE_FLOWS',
    'CONCURRENT_DUPLICATE_CAPABILITY_EXACTLY_ONE_COMMIT',
  ]);
  for (const required of [
    'WRONG_SCHEMA_VERSION',
    'WRONG_SCHEMA_DIGEST',
    'NONCANONICAL_CBOR',
    'COSE_PURPOSE_TAMPER',
    'COSE_KEY_TAMPER',
    'COSE_SIGNATURE_TAMPER',
    'READY_BEFORE_FINALIZED',
    'READY_WITHOUT_VERIFIED_SIGNED_SHARD',
    'REPLACEMENT_BEFORE_INVALIDATION',
    'REPLACEMENT_NON_REORG_PREDECESSOR',
    'REPLACEMENT_SAME_GENERATION',
    'REPLACEMENT_INCOMPLETE',
    'REPLACEMENT_STALE',
    'REPLACEMENT_NONFINAL',
    'DIRECT_SQL_REPLACEMENT_LINK_TAMPER',
    'DIRECT_RUNTIME_FACT_STATE_ROLLBACK',
    'DIRECT_RUNTIME_REPLACEMENT_UNLINK_OR_RELINK',
    'DIRECT_RUNTIME_INVALIDATION_DELETE',
    'UNSAFE_SECURITY_DEFINER_OWNER_OR_SEARCH_PATH',
    'HOSTILE_SEARCH_PATH_FUNCTION_SUBSTITUTION',
    'UNAUTHORIZED_LIFECYCLE_FUNCTION_CALL',
    'PERSISTENT_GUC_FORGERY_WITHOUT_CAPABILITY',
    'MISSING_DATABASE_MUTATION_CAPABILITY',
    'FORGED_DATABASE_MUTATION_CAPABILITY',
    'POST_COMMIT_CAPABILITY_REPLAY',
    'CAPABILITY_TENANT_REBIND',
    'CAPABILITY_SCHEMA_REBIND',
    'CAPABILITY_PAYLOAD_REBIND',
    'CAPABILITY_SIGNATURE_REBIND',
    'CAPABILITY_LIFECYCLE_OPERATION_REBIND',
    'CAPABILITY_NONCE_REBIND',
    'RUNTIME_CAPABILITY_GUC_NAMESPACE_ABSENT',
    'RUNTIME_CAPABILITY_GUC_CURRENT_SETTING_DENIED',
    'RUNTIME_CAPABILITY_GUC_PG_SETTINGS_ABSENT',
    'HARNESS_ONLY_DURABLE_REPLAY_STATE_READ',
    'PARAMETERIZED_ONE_SHOT_RUNTIME_CAPABILITY_INPUTS',
    'RUNTIME_SECRET_OR_REPLAY_STATE_ACCESS',
    'RUNTIME_REPLAY_STATE_HELPER_ORACLE',
    'RUNTIME_ATTACK_NAMESPACE_FUNCTION_VIEW_DISCOVERY',
    'RUNTIME_OLD_ATTACK_SCHEMA_CALL',
    'RUNTIME_GENERIC_HMAC_SIGNER_ACCESS',
    'CONCURRENT_CAPABILITY_REPLAY',
    'SOURCE_TEXT_ONLY_PROOF',
  ]) {
    assert.equal(fixture.negative.includes(required), true, required);
  }
  const proofHarness = readFileSync(
    'tests/integration/facts/run-postgres18-gate3-proof.sh',
    'utf8',
  );
  const runtimeProof = readFileSync('tests/integration/facts/postgres18-gate3-proof.sql', 'utf8');
  const capabilityHarness = readFileSync(
    'tests/integration/facts/i05-gate3-runtime-capability-harness.mjs',
    'utf8',
  );
  const migration = readFileSync(
    'migrations/postgres/facts/0001_fact_bridge_integrity.sql',
    'utf8',
  );
  assert.doesNotMatch(proofHarness, /openpc_attack/u);
  assert.doesNotMatch(proofHarness, /capability_nonce_hex|capability_mac_hex/u);
  assert.doesNotMatch(runtimeProof, /set_config\('openpc\.test_capability_/u);
  assert.match(capabilityHarness, /facts\.mutation_capability_replay/u);
  assert.match(capabilityHarness, /values:.*nonce.*mac/su);
  assert.match(
    runtimeProof,
    /invalid_schema_name OR undefined_function OR insufficient_privilege/u,
  );
  assert.match(runtimeProof, /I05_GATE3_RUNTIME_ATTACK_TOPOLOGY_DISCOVERY_SURFACE/u);
  assert.doesNotMatch(migration, /consumed_capability|openpc_attack/iu);
});

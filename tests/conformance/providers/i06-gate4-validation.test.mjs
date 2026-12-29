import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const ROOT = new URL('../../../', import.meta.url).pathname;
const STORE = 'services/indexer-adapter/src/store.rs';
const RUST_PROOF = 'services/indexer-adapter/src/bin/i06_gate3_candidate_store_proof.rs';
const bytes = (path) => readFileSync(new URL(path, `file://${ROOT}`));

test('I06 Gate4 enforces the C17 generation-child-checkpoint-outbox lock order', () => {
  const store = bytes(STORE).toString('utf8');
  const persist = store.match(
    /pub async fn persist_batch\([\s\S]*?\n {4}\}(?=\n\n {4}pub async fn invalidate_reorg)/u,
  )?.[0];
  const reorg = store.match(
    /pub async fn invalidate_reorg\([\s\S]*?\n {4}\}(?=\n\n {4}pub async fn close)/u,
  )?.[0];
  const checkpointState = store.match(
    /async fn read_partition_checkpoint_state_after_generation_lock\([\s\S]*?\n\}/u,
  )?.[0];
  assert.ok(persist);
  assert.ok(reorg);
  assert.ok(checkpointState);
  assert.doesNotMatch(checkpointState, /FOR UPDATE/u);

  const appendOrder = [
    'lock_generation_root(',
    'read_partition_checkpoint_state_after_generation_lock(',
    'for block in material.blocks()',
    'for record_material in material.records()',
    'INSERT INTO candidate.checkpoint(',
    'lock_outbox_head(',
  ].map((owner) => persist.indexOf(owner));
  assert.ok(
    appendOrder.every(
      (offset, index) => offset >= 0 && (index === 0 || offset > appendOrder[index - 1]),
    ),
  );

  const observedHead = reorg.match(
    /let observed_head_rows = sqlx::query\([\s\S]*?\.fetch_all\(&mut \*transaction\)\s*\.await\?;/u,
  )?.[0];
  assert.ok(observedHead);
  assert.doesNotMatch(observedHead, /FOR UPDATE/u);
  const reorgOrder = [
    'lock_generation_root(',
    'let observed_head_rows = sqlx::query',
    'let block_rows = sqlx::query',
    'let event_rows = sqlx::query',
    'let checkpoint_rows = sqlx::query',
    'locked_head_matches != 1',
    'lock_outbox_head(',
  ].map((owner) => reorg.indexOf(owner));
  assert.ok(
    reorgOrder.every(
      (offset, index) => offset >= 0 && (index === 0 || offset > reorgOrder[index - 1]),
    ),
  );
  assert.match(reorg, /ORDER BY candidate_block_id FOR UPDATE/u);
  assert.match(reorg, /ORDER BY candidate_event_id FOR UPDATE/u);
  assert.match(reorg, /ORDER BY checkpoint_kind,batch_sequence,checkpoint_id FOR UPDATE/u);
});

test('I06 Gate4 serializes append and reorg and proves both winner dispositions', () => {
  const store = bytes(STORE).toString('utf8');
  const proof = bytes(RUST_PROOF).toString('utf8');
  const persist = store.match(
    /pub async fn persist_batch\([\s\S]*?\n {4}\}(?=\n\n {4}pub async fn invalidate_reorg)/u,
  )?.[0];
  const reorg = store.match(
    /pub async fn invalidate_reorg\([\s\S]*?\n {4}\}(?=\n\n {4}pub async fn close)/u,
  )?.[0];
  assert.ok(persist);
  assert.ok(reorg);
  assert.ok(
    persist.indexOf('lock_generation_root(') < persist.indexOf('validate_database_binding('),
  );
  assert.ok(
    reorg.indexOf('lock_generation_root(') < reorg.indexOf('FROM candidate.candidate_partition cp'),
  );
  assert.match(
    store,
    /SELECT projection_generation_id[\s\S]*?participant_id=\$1 AND privacy_domain_id=\$2 AND projection_generation_id=\$3[\s\S]*?FOR UPDATE/u,
  );

  assert.match(
    proof,
    /tokio::join!\(\s*store\.persist_batch\(&material_one\),\s*genesis_contender\.persist_batch\(&material_one\)[\s\S]*?I06_GATE3_GENESIS_CONTENTION_NOT_SERIALIZED/u,
  );
  assert.match(
    proof,
    /let short_range = reorg_invalidation\([\s\S]*?let short_range_rejected =\s*reorg_invalid_without_recording\(store, database_url, &short_range\)\.await\?/u,
  );
  assert.match(
    proof,
    /store\.invalidate_reorg\(&invalidation\)\.await\?;[\s\S]*?let before_reorg_fence = product_table_snapshot\(&database_url\)\.await\?;[\s\S]*?PersistenceOutcome::QuarantinedPredecessorMismatch[\s\S]*?before_reorg_fence\.outbox == after_reorg_fence\.outbox[\s\S]*?before_reorg_fence\.invalidation == after_reorg_fence\.invalidation/u,
  );
});

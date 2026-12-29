import { resolve } from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';

const read = (path) => readFileSync(path);
const text = (path) => read(path).toString('utf8');
const hash = (path) => createHash('sha256').update(read(path)).digest('hex');
const json = (path) => JSON.parse(text(path));

const M12_M15_IDENTITY_OWNERSHIP_V1 = [
  ['M12-I01', ['P', 'N-PARTICIPANT', 'N-PRIVACY', 'N-CROSS-TENANT']],
  ['M12-I02', ['P', 'N-OPERATION', 'N-CORRELATION', 'N-RESOURCE-RELABEL']],
  ['M12-I03', ['P', 'N-SOURCE-ID', 'N-SOURCE-URN-TYPE', 'N-SOURCE-URN-SUFFIX']],
  ['M12-I04', ['P', 'N-INDEXER-ID', 'N-INDEXER-URN-TYPE', 'N-INDEXER-URN-SUFFIX']],
  ['M12-I05', ['P', 'N-PROFILE-ID', 'N-PLAN-ID', 'N-RESOURCE-RELABEL']],
  ['M12-I06', ['P', 'N-GENERATION-ID', 'N-GENERATION-URN-TYPE', 'N-GENERATION-URN-SUFFIX']],
  ['M12-I07', ['P', 'N-CALLER-UUID', 'N-RELABEL', 'N-URN-TYPE', 'N-URN-SUFFIX', 'N-CROSS-TENANT']],
  [
    'M12-I08',
    [
      'P',
      'N-PARTICIPANT',
      'N-PRIVACY',
      'N-GENERATION',
      'N-SOURCE-PROFILE',
      'N-PLAN-DIGEST',
      'N-SOURCE-ID',
      'N-PARTITION-ID',
      'N-RANGE',
      'N-CBOR',
      'N-BINDING-DIGEST',
    ],
  ],
  [
    'M13-I09',
    [
      'P',
      'N-SOURCE-PROFILE',
      'N-REORG-PROFILE',
      'N-PLAN',
      'N-SCHEMA',
      'N-GENERATION',
      'N-GENERATION-SOURCE',
      'N-GENERATION-SCHEMA',
      'N-UUID-SUBSTITUTION',
    ],
  ],
  [
    'M13-I10',
    [
      'P-EVENT-LOG',
      'P-STATE-CALL',
      'P-TRANSACTION-RECEIPT',
      'P-BLOCK-HEADER',
      'P-FULL-BLOCK-TRANSACTIONS',
      'N-EVENT-TYPE-MISSING',
      'N-EVENT-ADDRESS-MISSING',
      'N-NONEVENT-TYPE-PRESENT',
      'N-NONEVENT-ADDRESS-PRESENT',
      'N-STORE-SQL-DIVERGENCE',
    ],
  ],
  ['M14-I11', ['P', 'N-BLOCK-ID', 'N-BLOCK-HASH', 'N-PARENT-HASH', 'N-GENESIS-HASH', 'N-URN-LEAK']],
  [
    'M14-I12',
    ['P', 'N-SOURCE-DIGEST', 'N-FINALITY-DIGEST', 'N-FINALITY-STATE', 'N-CALLER-FINALITY'],
  ],
  ['M14-I13', ['P', 'N-EVENT-ID', 'N-URN-TYPE', 'N-URN-SUFFIX', 'N-CROSS-PARTITION']],
  [
    'M14-I14',
    [
      'P',
      'N-VARIANT',
      'N-SCHEMA',
      'N-NORMALIZED',
      'N-EVIDENCE',
      'N-KEY',
      'N-PAYLOAD',
      'N-DIGEST-PREFIX',
      'N-IMMUTABILITY',
    ],
  ],
  [
    'M14-I15',
    [
      'P',
      'N-CHECKPOINT-ID',
      'N-POSITION-CBOR',
      'N-POSITION-DIGEST',
      'N-CURSOR-DIGEST',
      'N-IMMUTABILITY',
    ],
  ],
  [
    'M14-I16',
    [
      'P-GENESIS',
      'P-SUCCESSOR',
      'N-BATCH-ID',
      'N-SEQUENCE',
      'N-BATCH-DIGEST',
      'N-PREDECESSOR',
      'N-GENESIS',
      'N-REPLAY-CONFLICT',
      'N-GAP',
    ],
  ],
  [
    'M14-I17',
    [
      'P-NONEMPTY',
      'P-EMPTY',
      'P-JSON-CBOR',
      'N-OBSERVATION-ORDER',
      'N-OBSERVATION-COUNT',
      'N-DECODE-MISSING-SOURCE-ID',
      'N-DECODE-MISSING-SEQUENCE',
      'N-DECODE-MISSING-ERROR-DIGEST',
      'N-DECODE-MISSING-EVIDENCE-DIGEST',
      'N-DECODE-SWAPPED-DIGESTS',
      'N-DECODE-MALFORMED-SOURCE-ID',
      'N-DECODE-MALFORMED-SEQUENCE',
      'N-DECODE-MALFORMED-ERROR-DIGEST',
      'N-DECODE-MALFORMED-EVIDENCE-DIGEST',
      'N-DECODE-REORDERED',
      'N-DECODE-DUPLICATE-SEQUENCE',
      'N-DECODE-COUNT',
      'N-DECODE-EXTRA-FIELD',
      'N-DECODE-EXTRA-ANCHOR',
      'N-DECODE-JSON-CBOR',
    ],
  ],
  [
    'M14-I18',
    ['P', 'N-EVENT-ID', 'N-PAYLOAD-CBOR', 'N-PAYLOAD-DIGEST', 'N-DATADIGEST', 'N-JSON-CBOR'],
  ],
  [
    'M14-I19',
    [
      'P',
      'N-AGGREGATE-ID',
      'N-AGGREGATE-TYPE',
      'N-SEQUENCE',
      'N-SOURCE',
      'N-SUBJECT',
      'N-ORDERING-KEY',
      'N-EVENT-ORDER',
    ],
  ],
  ['M15-I20', ['P', 'N-MALFORMED-UUID', 'N-CALLER-UUID', 'N-OPENPC-URN', 'N-RELABEL']],
  [
    'M15-I21',
    [
      'P',
      'N-PARTITION',
      'N-SEQUENCE',
      'N-INVALIDATION-ID',
      'N-REPLACEMENT-SAME-TX',
      'N-REPLACEMENT-BEFORE-INVALIDATION',
    ],
  ],
  [
    'M15-I22',
    [
      'P',
      'N-EMPTY',
      'N-ORDER',
      'N-DUPLICATE',
      'N-UNKNOWN-CANDIDATE',
      'N-CROSS-PARTITION',
      'N-URN-TYPE',
      'N-URN-SUFFIX',
    ],
  ],
  [
    'M15-I23',
    [
      'P',
      'N-CHAIN',
      'N-GENESIS',
      'N-NETWORK',
      'N-SELECTOR',
      'N-BLOCK-NUMBER',
      'N-BLOCK-HASH',
      'N-PENDING-AUTHORITY',
      'N-OLD-ANCHOR-ABSENT',
      'N-SAME-ANCHOR',
      'N-RANGE',
    ],
  ],
  [
    'M15-I24',
    [
      'P',
      'N-RAW-DIGEST',
      'N-WIRE-PREFIX',
      'N-WIRE-VALUE',
      'N-URN-SUBSTITUTION',
      'N-EVIDENCE-IDENTITY-SUBSTITUTION',
    ],
  ],
].map(([row, suffixes]) => ({ row, suffixes }));

const assertionIds = () =>
  M12_M15_IDENTITY_OWNERSHIP_V1.flatMap(({ row, suffixes }) =>
    suffixes.map((suffix) => `I06-G3-${row}-${suffix}`),
  );

// This registry is an index to independently executable owners. Its presence is not semantic
// proof; the controller audit follows every ID from its authoritative source to its consumer.
const AUTHORITY_DERIVATION_RELATION_IDS = Object.freeze([
  'I06-G3-M01-R01',
  'I06-G3-M01-R02',
  'I06-G3-M01-R03',
  'I06-G3-M01-R04',
  'I06-G3-M02-R01',
  'I06-G3-M02-R02',
  'I06-G3-M02-R03',
  'I06-G3-M03-R01',
  'I06-G3-M03-R02',
  'I06-G3-M03-R03',
  'I06-G3-M04-R01',
  'I06-G3-M04-R02',
  'I06-G3-M05-R01',
  'I06-G3-M05-R02',
  'I06-G3-M05-R03',
  'I06-G3-M06-R01',
  'I06-G3-M06-R02',
  'I06-G3-M07-R01',
  'I06-G3-M08-R01',
  'I06-G3-M08-R02',
  'I06-G3-M09-R01',
  'I06-G3-M09-R02',
  'I06-G3-M10-R01',
  'I06-G3-M11-R01',
  'I06-G3-M11-R02',
  'I06-G3-M12-I01',
  'I06-G3-M12-I02',
  'I06-G3-M12-I03',
  'I06-G3-M12-I04',
  'I06-G3-M12-I05',
  'I06-G3-M12-I06',
  'I06-G3-M12-I07',
  'I06-G3-M12-I08',
  'I06-G3-M13-I09',
  'I06-G3-M13-I10',
  'I06-G3-M13-R01',
  'I06-G3-M14-I11',
  'I06-G3-M14-I12',
  'I06-G3-M14-I13',
  'I06-G3-M14-I14',
  'I06-G3-M14-I15',
  'I06-G3-M14-I16',
  'I06-G3-M14-I17',
  'I06-G3-M14-I18',
  'I06-G3-M14-I19',
  'I06-G3-M15-I20',
  'I06-G3-M15-I21',
  'I06-G3-M15-I22',
  'I06-G3-M15-I23',
  'I06-G3-M15-I24',
  'I06-G3-M16-R01',
  'I06-G3-M16-R02',
  'I06-G3-M16-R03',
  'I06-G3-M16-R04',
  'I06-G3-M17-R01',
  'I06-G3-M17-R02',
  'I06-G3-M18-R01',
  'I06-G3-M18-R02',
  'I06-G3-M18-R03',
  'I06-G3-M19-R01',
  'I06-G3-M20-R01',
  'I06-G3-M21-R01',
  'I06-G3-M21-R02',
  'I06-G3-M22-R01',
  'I06-G3-M22-R02',
  'I06-G3-M22-R03',
]);

const PENDING_CAUSAL_RELATION_IDS = new Set(['I06-G3-M22-R01', 'I06-G3-M22-R02', 'I06-G3-M22-R03']);

const NODE_PREREQUISITE_PROOFS = Object.freeze({
  m01M11CodeFirst: 'M01_M11_CODE_FIRST',
  m12M15DatabaseStructure: 'M12_M15_DATABASE_STRUCTURE',
  m12M15RunnerResource: 'M12_M15_RUNNER_RESOURCE',
  m12M15RequestContext: 'M12_M15_REQUEST_CONTEXT',
  m12M15SqlPreflight: 'M12_M15_SQL_PREFLIGHT',
  materialAndStreamOwners: 'MATERIAL_AND_STREAM_OWNERS',
  m16M21StaticApiFixture: 'M16_M21_STATIC_API_FIXTURE',
  wireContracts: 'WIRE_CONTRACTS',
  runtime170: 'RUNTIME_170_ID_BIJECTION',
});

const successfulNodePrerequisiteProofs = new Set();

const recordNodePrerequisiteProof = (proof) => {
  assert.equal(Object.values(NODE_PREREQUISITE_PROOFS).includes(proof), true, proof);
  assert.equal(successfulNodePrerequisiteProofs.has(proof), false, `duplicate proof:${proof}`);
  successfulNodePrerequisiteProofs.add(proof);
};

const RELATION_OWNER_COMMANDS = Object.freeze({
  providerApi: ['test', '-p', 'pc-provider-api', '--locked', '--', '--nocapture'],
  multiRpc: ['test', '-p', 'openpc-multi-rpc', '--locked', '--', '--nocapture'],
  broker: ['test', '-p', 'openpc-broker', '--locked', '--', '--nocapture'],
  indexerLib: ['test', '-p', 'openpc-indexer-adapter', '--lib', '--locked', '--', '--nocapture'],
  indexerProof: [
    'test',
    '-p',
    'openpc-indexer-adapter',
    '--bin',
    'i06_gate3_candidate_store_proof',
    '--locked',
    '--',
    '--nocapture',
  ],
  explorer: ['test', '-p', 'openpc-explorer-adapter', '--locked', '--', '--nocapture'],
  theGraph: ['test', '-p', 'openpc-thegraph-adapter', '--locked', '--', '--nocapture'],
  subquery: ['test', '-p', 'openpc-subquery-adapter', '--locked', '--', '--nocapture'],
});

// Each group names the database-free owner tests that must execute successfully before its exact
// relations can be emitted. The registry above remains only the independent expected-set index.
const PHASE_A_RELATION_OWNER_GROUPS = Object.freeze([
  {
    command: 'multiRpc',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.m01M11CodeFirst,
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
    ],
    tests: [
      'normalization::tests::local_eth_getlogs_request_and_exact_positive_empty_vectors',
      'normalization::tests::local_eth_getlogs_permutation_and_duplicate_closure',
      'normalization::tests::local_eth_getlogs_complete_negative_corpus',
    ],
    relations: ['I06-G3-M01-R01', 'I06-G3-M01-R02', 'I06-G3-M03-R01', 'I06-G3-M03-R02'],
  },
  {
    command: 'multiRpc',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m01M11CodeFirst],
    tests: ['runtime::tests::local_fixture_configuration_is_construction_and_resource_bound'],
    relations: ['I06-G3-M01-R03', 'I06-G3-M02-R01', 'I06-G3-M02-R02'],
  },
  {
    command: 'multiRpc',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m01M11CodeFirst],
    tests: [
      'runtime::tests::shared_terminal_derivation_closes_conflicting_quorums_and_equal_time_hedges',
    ],
    relations: ['I06-G3-M01-R04', 'I06-G3-M02-R03', 'I06-G3-M11-R01'],
  },
  {
    command: 'multiRpc',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.m01M11CodeFirst,
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
    ],
    tests: [
      'runtime::tests::provider_observed_anchor_is_derived_from_decoded_result_before_terminal_witness',
    ],
    relations: ['I06-G3-M03-R03'],
  },
  {
    command: 'multiRpc',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m01M11CodeFirst],
    tests: [
      'runtime::tests::retry_failover_require_observed_eligible_failure_and_remaining_budgets',
    ],
    relations: ['I06-G3-M04-R01', 'I06-G3-M04-R02'],
  },
  {
    command: 'multiRpc',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.m01M11CodeFirst,
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
    ],
    tests: [
      'normalization::tests::governed_write_bytes_own_raw_transaction_without_inventing_its_hash',
      'normalization::tests::governed_write_response_is_duplicate_free_id_bound_and_hash_exact',
      'runtime::tests::submitted_bytes_match_prepared_identity_before_any_send',
    ],
    relations: ['I06-G3-M05-R01', 'I06-G3-M05-R03', 'I06-G3-M09-R01'],
  },
  {
    command: 'broker',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m01M11CodeFirst],
    tests: ['tests::inactive_unqualified_m29_is_zero_send_and_has_no_synthetic_hash'],
    relations: ['I06-G3-M05-R02'],
  },
  {
    command: 'multiRpc',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m01M11CodeFirst],
    tests: [
      'journal::tests::journal_lease_and_prepared_recovery_are_exclusive_single_use',
      'journal::tests::journal_rejects_truncation_tamper_unknown_version_and_forbidden_transitions',
      'journal::tests::started_reopen_is_ambiguous_and_never_resubmitted',
      'journal::tests::governed_write_transitions_preserve_exact_bindings',
      'journal::tests::reconciliation_observes_only_and_never_resubmits',
    ],
    relations: [
      'I06-G3-M06-R01',
      'I06-G3-M06-R02',
      'I06-G3-M07-R01',
      'I06-G3-M08-R01',
      'I06-G3-M08-R02',
      'I06-G3-M09-R02',
    ],
  },
  {
    command: 'providerApi',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m01M11CodeFirst],
    tests: [
      'validation::tests::provider::resolution_truth_and_recovery_eligibility_table_is_closed',
    ],
    relations: ['I06-G3-M10-R01'],
  },
  {
    command: 'multiRpc',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m01M11CodeFirst, NODE_PREREQUISITE_PROOFS.wireContracts],
    tests: ['event::tests::seven_events_are_closed_and_privacy_safe'],
    relations: ['I06-G3-M11-R02'],
  },
  {
    command: 'indexerLib',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.m12M15DatabaseStructure,
      NODE_PREREQUISITE_PROOFS.m12M15RunnerResource,
      NODE_PREREQUISITE_PROOFS.m12M15RequestContext,
      NODE_PREREQUISITE_PROOFS.m12M15SqlPreflight,
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
    ],
    tests: [
      'candidate::tests::candidate_binding_accepts_only_uuid_v7',
      'candidate::tests::candidate_material_binds_each_identity_kind_to_the_single_profile_data_class',
      'candidate::tests::candidate_material_rejects_all_batch_local_database_identity_duplicates',
      'candidate::tests::candidate_schema_is_variant_closed_and_content_bound',
    ],
    relations: [
      'I06-G3-M12-I01',
      'I06-G3-M12-I02',
      'I06-G3-M12-I03',
      'I06-G3-M12-I04',
      'I06-G3-M12-I05',
      'I06-G3-M12-I06',
      'I06-G3-M12-I07',
      'I06-G3-M12-I08',
    ],
  },
  {
    command: 'indexerLib',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.m12M15DatabaseStructure,
      NODE_PREREQUISITE_PROOFS.m12M15RunnerResource,
      NODE_PREREQUISITE_PROOFS.m12M15RequestContext,
      NODE_PREREQUISITE_PROOFS.m12M15SqlPreflight,
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
    ],
    tests: [
      'store::tests::projection_profile_truth_table_is_closed',
      'candidate::tests::candidate_material_rejects_cross_class_mixed_and_ambiguous_profile_identity',
    ],
    relations: ['I06-G3-M13-I09', 'I06-G3-M13-I10', 'I06-G3-M13-R01'],
  },
  {
    command: 'indexerLib',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.m12M15DatabaseStructure,
      NODE_PREREQUISITE_PROOFS.m12M15RunnerResource,
      NODE_PREREQUISITE_PROOFS.m12M15RequestContext,
      NODE_PREREQUISITE_PROOFS.m12M15SqlPreflight,
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
      NODE_PREREQUISITE_PROOFS.wireContracts,
    ],
    tests: [
      'candidate::tests::authoritative_empty_material_has_no_record_identity_and_preserves_empty_invariants',
      'candidate::tests::candidate_material_requires_complete_durable_coverage',
      'candidate::tests::candidate_material_rejects_all_batch_local_database_identity_duplicates',
      'store::tests::canonical_wire_cbor_and_digest_helpers_are_deterministic',
      'store::tests::decode_failure_wire_owner_is_closed_and_field_complete',
    ],
    relations: [
      'I06-G3-M14-I11',
      'I06-G3-M14-I12',
      'I06-G3-M14-I13',
      'I06-G3-M14-I14',
      'I06-G3-M14-I15',
      'I06-G3-M14-I16',
      'I06-G3-M14-I17',
      'I06-G3-M14-I18',
      'I06-G3-M14-I19',
    ],
  },
  {
    command: 'indexerProof',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.m12M15DatabaseStructure,
      NODE_PREREQUISITE_PROOFS.m12M15RunnerResource,
      NODE_PREREQUISITE_PROOFS.m12M15RequestContext,
      NODE_PREREQUISITE_PROOFS.m12M15SqlPreflight,
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
      NODE_PREREQUISITE_PROOFS.wireContracts,
    ],
    tests: [
      'tests::all_supposed_valid_proof_fixtures_cross_constructor_admission',
      'tests::reorg_invalidation_derives_anchor_from_selected_provider_observation',
    ],
    relations: [
      'I06-G3-M15-I20',
      'I06-G3-M15-I21',
      'I06-G3-M15-I22',
      'I06-G3-M15-I23',
      'I06-G3-M15-I24',
    ],
  },
  {
    command: 'explorer',
    nodeProofs: [
      NODE_PREREQUISITE_PROOFS.materialAndStreamOwners,
      NODE_PREREQUISITE_PROOFS.m16M21StaticApiFixture,
    ],
    tests: [
      'runtime::tests::explorer_configuration_is_fixed_resource_bound_and_loopback_only',
      'runtime::tests::narrowing_rejects_disallowed_fields_filters_and_ranges',
      'runtime::tests::explorer_bounded_jcs_has_independent_known_answers_and_rejects_outside_domain',
      'runtime::tests::explorer_authoritative_empty_requires_affirmative_complete_coverage',
      'runtime::tests::explorer_handoff_preserves_identity_order_sequence_and_provenance',
      'runtime::tests::loopback_request_is_narrowed_and_never_contains_the_secret',
      'runtime::tests::local_request_rejection_does_not_consume_budget_or_open_transport',
    ],
    relations: [
      'I06-G3-M16-R01',
      'I06-G3-M16-R02',
      'I06-G3-M16-R03',
      'I06-G3-M16-R04',
      'I06-G3-M17-R01',
    ],
  },
  {
    command: 'explorer',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m16M21StaticApiFixture],
    tests: [
      'local_fixture_config::explorer_candidate_boundary_is_closed',
      'local_fixture_config::explorer_has_no_fact_authority',
    ],
    relations: ['I06-G3-M17-R02'],
  },
  {
    command: 'theGraph',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m16M21StaticApiFixture],
    tests: [
      'manifest::tests::native_event_only_project_parses_exact_fixture',
      'manifest::tests::native_event_only_project_rejects_closed_negative_corpus',
      'manifest::tests::native_event_only_project_projects_only_selected_exact_candidate',
    ],
    relations: ['I06-G3-M18-R01', 'I06-G3-M18-R02', 'I06-G3-M18-R03'],
  },
  {
    command: 'theGraph',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m16M21StaticApiFixture],
    tests: ['tests::graph_runtime_remains_external_candidate_only'],
    relations: ['I06-G3-M19-R01'],
  },
  {
    command: 'subquery',
    nodeProofs: [NODE_PREREQUISITE_PROOFS.m16M21StaticApiFixture],
    tests: [
      'tests::managed_subquery_is_future_absent',
      'tests::subquery_r1_negative_closure_has_zero_runtime_dependency',
      'tests::complete_profile_precedes_boundary_booleans',
    ],
    relations: ['I06-G3-M20-R01', 'I06-G3-M21-R01', 'I06-G3-M21-R02'],
  },
]);

const runDatabaseFreeRelationOwners = () => {
  const outputs = new Map();
  for (const command of new Set(PHASE_A_RELATION_OWNER_GROUPS.map(({ command }) => command))) {
    const args = RELATION_OWNER_COMMANDS[command];
    assert.ok(args, `unknown relation owner command:${command}`);
    outputs.set(
      command,
      execFileSync('cargo', args, {
        encoding: 'utf8',
        env: {
          ...process.env,
          OPENPC_TEST_TMP_ROOT:
            process.env.OPENPC_TEST_TMP_ROOT ??
            resolve(import.meta.dirname, '../../../../Agents/tmp'),
          RUST_TEST_THREADS: '1',
        },
        maxBuffer: 32 * 1024 * 1024,
      }),
    );
  }
  return outputs;
};

const phaseADisposition = (relation) => {
  if (relation === 'I06-G3-M05-R02' || relation === 'I06-G3-M17-R02') {
    return 'FORMAL_EXTERNAL_ONLY_NEGATIVE_BOUNDARY_PROVEN';
  }
  if (relation === 'I06-G3-M18-R03') {
    return 'IMMUTABLE_REUSE_RECEIPT_VERIFIED_FRESH_CODEGEN_BUILD_PENDING_FINAL_SUITE';
  }
  if (relation === 'I06-G3-M19-R01' || relation === 'I06-G3-M20-R01') {
    return 'OUT_OF_STAGE_NEGATIVE_BOUNDARY_PROVEN';
  }
  if (relation === 'I06-G3-M10-R01' || relation.startsWith('I06-G3-M21-')) {
    return 'IMMUTABLE_REUSE_VERIFIED';
  }
  if (relation === 'I06-G3-M11-R02') {
    return 'IMMUTABLE_REUSE_WITH_REPLAY_VERIFIED';
  }
  return 'IMPLEMENT_NOW_PHASE_A_PROVEN';
};

const emitPhaseARelationDispositions = (outputs, nodeProofs, emit) => {
  const validated = [];
  for (const group of PHASE_A_RELATION_OWNER_GROUPS) {
    const output = outputs.get(group.command);
    assert.ok(output, `missing relation owner output:${group.command}`);
    for (const ownerTest of group.tests) {
      const escapedOwnerTest = ownerTest.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
      assert.match(output, new RegExp(`^test ${escapedOwnerTest} \\.\\.\\. ok$`, 'mu'));
    }
    for (const nodeProof of group.nodeProofs) {
      assert.equal(nodeProofs.has(nodeProof), true, `missing prerequisite proof:${nodeProof}`);
    }
    for (const relation of group.relations) {
      assert.equal(PENDING_CAUSAL_RELATION_IDS.has(relation), false, `premature PASS:${relation}`);
      validated.push({
        relation,
        command: group.command,
        tests: group.tests,
        nodeProofs: group.nodeProofs,
        disposition: phaseADisposition(relation),
      });
    }
  }

  const expectedPhaseA = AUTHORITY_DERIVATION_RELATION_IDS.filter(
    (id) => !PENDING_CAUSAL_RELATION_IDS.has(id),
  );
  assert.equal(validated.length, 63);
  assert.equal(new Set(validated.map(({ relation }) => relation)).size, 63);
  assert.deepEqual(sorted(validated.map(({ relation }) => relation)), sorted(expectedPhaseA));

  for (const proof of validated) {
    emit(
      `I06_GATE3_RELATION_PREREQUISITES|${proof.relation}|cargo:${proof.command}:${proof.tests.join(',')}|node:${proof.nodeProofs.join(',')}|${proof.disposition}|PASS`,
    );
    emit(`I06_GATE3_RELATION|${proof.command}|${proof.tests.join(',')}|${proof.relation}|PASS`);
  }
  return validated.map(({ relation }) => relation);
};

const SQL_DATABASE_IDS = new Set([
  'I06-G3-M12-I01-N-CROSS-TENANT',
  'I06-G3-M12-I07-N-CALLER-UUID',
  'I06-G3-M12-I07-N-CROSS-TENANT',
  'I06-G3-M12-I08-N-PARTICIPANT',
  'I06-G3-M12-I08-N-PRIVACY',
  'I06-G3-M12-I08-N-GENERATION',
  'I06-G3-M12-I08-N-SOURCE-PROFILE',
  'I06-G3-M12-I08-N-PLAN-DIGEST',
  'I06-G3-M12-I08-N-SOURCE-ID',
  'I06-G3-M12-I08-N-PARTITION-ID',
  'I06-G3-M12-I08-N-RANGE',
  'I06-G3-M12-I08-N-CBOR',
  'I06-G3-M12-I08-N-BINDING-DIGEST',
  'I06-G3-M14-I11-N-BLOCK-ID',
  'I06-G3-M14-I11-N-BLOCK-HASH',
  'I06-G3-M14-I11-N-PARENT-HASH',
  'I06-G3-M14-I13-N-EVENT-ID',
  'I06-G3-M14-I13-N-CROSS-PARTITION',
  'I06-G3-M14-I14-N-IMMUTABILITY',
  'I06-G3-M14-I15-N-CHECKPOINT-ID',
  'I06-G3-M14-I15-N-POSITION-CBOR',
  'I06-G3-M14-I15-N-POSITION-DIGEST',
  'I06-G3-M14-I15-N-IMMUTABILITY',
  'I06-G3-M14-I18-N-EVENT-ID',
  'I06-G3-M14-I18-N-PAYLOAD-CBOR',
  'I06-G3-M14-I18-N-PAYLOAD-DIGEST',
  'I06-G3-M15-I20-N-MALFORMED-UUID',
  'I06-G3-M15-I20-N-CALLER-UUID',
  'I06-G3-M15-I21-N-INVALIDATION-ID',
]);

const STORE_INTERNAL_IDS = new Set([
  'I06-G3-M14-I17-P-JSON-CBOR',
  'I06-G3-M14-I17-N-DECODE-JSON-CBOR',
  'I06-G3-M14-I18-N-JSON-CBOR',
]);

const sorted = (values) => [...values].sort();

const assertionOutputIds = (path, owner) => {
  const lines = text(path)
    .split('\n')
    .filter((line) => line.startsWith('I06_GATE3_ASSERTION|'));
  const ids = lines.map((line) => {
    const fields = line.split('|');
    assert.deepEqual(fields.length, 4, line);
    assert.equal(fields[0], 'I06_GATE3_ASSERTION', line);
    assert.equal(fields[1], owner, line);
    assert.equal(fields[3], 'PASS', line);
    return fields[2];
  });
  assert.equal(new Set(ids).size, ids.length, `${owner} duplicate runtime assertion`);
  return ids;
};

const generatedPayloadCases = (path) =>
  text(path)
    .split('\n')
    .filter((line) => line.startsWith('I06_GATE3_GENERATED_'))
    .map((line) => {
      const [kind, assertionId, schema, ...jsonParts] = line.split('|');
      assert.ok(kind === 'I06_GATE3_GENERATED_PAYLOAD' || kind === 'I06_GATE3_GENERATED_NEGATIVE');
      assert.match(assertionId, /^I06-G3-M\d{2}-I\d{2}-(?:P|N)-?[A-Z0-9-]*$/u);
      return { kind, assertionId, schema, value: JSON.parse(jsonParts.join('|')) };
    });

const gate3M2ProofBundle = () =>
  Object.freeze({
    common: text('migrations/postgres/common-primitives.sql'),
    candidate: text('services/indexer-adapter/src/candidate.rs'),
    indexerValidation: text('crates/pc-provider-api/src/validation/profile/indexer.rs'),
    indexerCargo: text('services/indexer-adapter/Cargo.toml'),
    rustProof: text('services/indexer-adapter/src/bin/i06_gate3_candidate_store_proof.rs'),
    sqlProof: text('tests/integration/indexers/candidate-index-postgres18-proof.sql'),
    store: text('services/indexer-adapter/src/store.rs'),
    migration0001: text('migrations/postgres/candidate-index/0001_initial.sql'),
    migration: text('migrations/postgres/candidate-index/0003_gate3_candidate_contract.sql'),
    multiRpcNormalization: text('services/multi-rpc/src/normalization.rs'),
    multiRpcRuntime: text('services/multi-rpc/src/runtime.rs'),
    runner: text('tests/integration/indexers/run-postgres18-gate3-proof.sh'),
    asyncapi: text('schemas/asyncapi/openpc-events.asyncapi.yaml'),
    predecessorFixture: text('tests/fixtures/indexers/candidate_projection.sql'),
  });

const withGate3M2Source = (bundle, owner, source) => Object.freeze({ ...bundle, [owner]: source });

const mutateExact = (source, before, after, label) => {
  const offsets = [];
  for (
    let offset = source.indexOf(before);
    offset !== -1;
    offset = source.indexOf(before, offset + 1)
  ) {
    offsets.push(offset);
  }
  assert.equal(offsets.length, 1, `${label}_MUTATION_TARGET_COUNT`);
  const [offset] = offsets;
  return `${source.slice(0, offset)}${after}${source.slice(offset + before.length)}`;
};

const mutateRustFunctionExact = (source, startNeedle, endNeedle, before, after, label) => {
  const boundaryOffset = (needle, boundary) => {
    const offsets = [];
    for (
      let offset = source.indexOf(needle);
      offset !== -1;
      offset = source.indexOf(needle, offset + 1)
    ) {
      offsets.push(offset);
    }
    assert.equal(offsets.length, 1, `${label}_FUNCTION_${boundary}_COUNT`);
    return offsets[0];
  };
  const start = boundaryOffset(startNeedle, 'START');
  const end = boundaryOffset(endNeedle, 'END');
  assert.ok(end > start, `${label}_FUNCTION_BOUNDARY_ORDER`);
  const functionSource = source.slice(start, end);
  const mutatedFunction = mutateExact(functionSource, before, after, label);
  return `${source.slice(0, start)}${mutatedFunction}${source.slice(end)}`;
};

const inspectM01M11Owners = (sources) => {
  const ownedSlice = (source, startNeedle, endNeedle, label) => {
    const starts = [...source.matchAll(new RegExp(startNeedle, 'gu'))];
    const ends = [...source.matchAll(new RegExp(endNeedle, 'gu'))];
    assert.equal(starts.length, 1, `${label}_START_OWNER`);
    assert.equal(ends.length, 1, `${label}_END_OWNER`);
    assert.ok(ends[0].index > starts[0].index, `${label}_OWNER_ORDER`);
    return source.slice(starts[0].index, ends[0].index);
  };
  const constructor = ownedSlice(
    sources.execution,
    'impl RouteExecutionContractV1 \\{',
    '\\nfn close_route_plan',
    'M01_CONTRACT',
  );
  assert.match(constructor, /derive_request_digest\(&request\)/u);
  assert.match(constructor, /asserted_request_digest\.is_some_and/u);
  assert.match(constructor, /original_instances\.insert/u);
  assert.match(constructor, /exclusion_keys\.insert/u);
  assert.match(constructor, /canonicalize_provider_order_with_excluded/u);
  assert.match(
    constructor,
    /request\s*\.request_deadline_millis\s*\.min\(first\.timeout_budget_millis\)/u,
  );
  assert.match(
    sources.execution,
    /encode_canonical_cbor\([\s\S]*22002_u64[\s\S]*openpc:route-request:v1/u,
  );
  assert.doesNotMatch(
    sources.execution,
    /#\[derive\([^)]*(?:Serialize|Deserialize)[^)]*\)\]\s*pub struct RouteExecutionContractV1/u,
  );
  assert.match(
    sources.providerTests,
    /const ROUTE_REQUEST_FIXTURE_DIGEST: &str =\s*"cf9e27c127a6826b74b96228e830ba2be7f50f47752cf3ece02154448b1c2d34"/u,
  );
  assert.match(sources.providerTests, /ROUTE_REQUEST_FIXTURE_PC_CBOR_HEX/u);
  assert.doesNotMatch(
    sources.providerTests,
    /0204ad946966afacbbfb24fd5d776a3b81d4ec66c017838fb4de0cb99cc6ae73/u,
  );

  const executeRead = ownedSlice(
    sources.runtime,
    'pub async fn execute_read\\(',
    '\\n\\}\\n\\n#\\[derive\\(Clone, Debug\\)\\]',
    'M02_RUNTIME',
  );
  for (const relation of [
    'LiveRouteState::try_new(&self.contract)',
    '.initial_wave()',
    '.hedge_wave(',
    '.next_recovery(',
    'while let Some(joined) = tasks.join_next().await',
    'preceding_recovery_attempt_id.as_deref()',
    '.finish_derived_read(',
  ])
    assert.ok(executeRead.includes(relation), `M02_RUNTIME_RELATION_${relation}`);
  assert.match(
    sources.state,
    /#\[tokio::test\(start_paused = true\)\][\s\S]*fn live_route_state_machine_is_time_deterministic_and_trace_complete/u,
  );
  assert.match(
    sources.state,
    /elapsed_millis < threshold \|\| self\.has_agreement\(observations\)/u,
  );
  assert.match(
    sources.state,
    /min_by_key\(\|\(_, observation\)\| \{[\s\S]*completed_at_millis[\s\S]*ordinal/u,
  );
  assert.match(
    sources.state,
    /preceding_recovery_attempt_id[\s\S]*position\(\|observation\| observation\.attempt_id == id\)/u,
  );
  assert.match(sources.state, /ResolutionTruth::RateLimited[\s\S]*RetrySameProvider/u);
  assert.match(
    sources.state,
    /ResolutionTruth::Unavailable \| ResolutionTruth::Timeout[\s\S]*FailoverWithinSnapshot/u,
  );
  for (const relation of [
    'pub struct LocalFixtureRouteExecutorV1',
    'pub fn for_i06_eth_get_logs',
    'fn local_fixture_request',
    'fn local_fixture_profile',
    'derive_provider_configuration_digest',
    'LOCAL_FIXTURE_CONFIGURATION_GENERATION',
    'profile.configuration_digest = configuration_digest.clone()',
    'endpoint.scheme() != "http"',
    'resolved_secret_fingerprint: hex_sha256(secret_resource.as_bytes())',
    'local://i06/multi-rpc/provider-token',
    'fixture-v1',
  ])
    assert.ok(sources.runtime.includes(relation), `M02_CONFIGURATION_OWNER_${relation}`);
  assert.ok(sources.runtime.includes('pub(crate) fn qualified_executor('));
  assert.doesNotMatch(sources.runtime, /pub fn from_qualified_source/u);
  assert.doesNotMatch(sources.runtime, /QualifiedRouteConfigurationSourceV1/u);
  assert.doesNotMatch(
    text('services/multi-rpc/src/lib.rs'),
    /pub use runtime::\{[^}]*ProviderEndpointBinding|derive_provider_configuration_digest/u,
  );
  assert.match(
    sources.state,
    /derive_normalized_parameter_digest_from_request\([\s\S]*read_request_bytes\(\)/u,
  );

  const draft = ownedSlice(
    sources.runtime,
    'fn to_draft\\(',
    '\\n\\}\\n\\nstruct LiveAttemptInput',
    'M02_DRAFT',
  );
  assert.match(
    draft,
    /AttemptState::Resolved[\s\S]*self\.truth == ResolutionTruth::Timeout[\s\S]*AttemptState::Unknown[\s\S]*AttemptState::Failed/u,
  );
  assert.equal((sources.runtime.match(/base\.response_digest = None;/gu) ?? []).length, 2);
  assert.match(
    sources.runtime,
    /invalid_and_partial_transport_results_close_terminal_witness[\s\S]*AttemptLifecycleV1::FailedAfterStart[\s\S]*normalized_response_digest\(\)\s*\.is_none\(\)/u,
  );

  const governedAdmission = ownedSlice(
    sources.normalization,
    'pub\\(crate\\) fn validate_governed_write_request\\(',
    'pub\\(crate\\) enum ValidatedM29ResponseV1',
    'M05_RAW_ADMISSION',
  );
  assert.match(governedAdmission, /parse_strict_json\(bytes, max_json_depth\)/u);
  assert.match(
    governedAdmission,
    /normalized_parameter_digest\(&Value::Array\(params\.clone\(\)\)\)/u,
  );
  assert.match(governedAdmission, /raw_signed_transaction: raw_transaction\.clone\(\)/u);
  for (const binding of [
    'request.action_intent != "ACT-RUNTIME_CREATE_SIGNED_SUBMISSION-V1"',
    'request.data_class != "WRITE_SUBMISSION"',
    'request.idempotency != IdempotencyClass::GovernedWrite',
  ])
    assert.ok(governedAdmission.includes(binding), `M05_GOVERNED_BINDING_${binding}`);
  assert.doesNotMatch(governedAdmission, /hex_sha256\(bytes\)/u);
  assert.doesNotMatch(
    sources.normalization,
    /744e9cb51f220242c4ff3da60fd9bb798a7efcfc05de098ae3212d6204fa8df5/u,
  );
  const brokerDispatch = ownedSlice(
    sources.broker,
    'pub fn dispatch\\(',
    '\\n    pub fn reconcile\\(',
    'M05_BROKER_ZERO_SEND',
  );
  assert.ok(
    brokerDispatch.indexOf('request.class == RequestClass::Write') <
      brokerDispatch.indexOf('self.sequence.fetch_add'),
    'M05_WRITE_REJECTS_BEFORE_ATTEMPT_ID',
  );
  assert.doesNotMatch(sources.broker, /fn dispatch_write\(/u);
  assert.match(sources.journal, /acquire_exclusive_lease\(&file\)\?/u);
  assert.match(sources.journal, /fn acquire_exclusive_lease[\s\S]*file\.try_lock\(\)/u);
  assert.match(sources.journal, /pub fn resume_prepared/u);
  assert.doesNotMatch(
    sources.journal,
    /#\[derive\([^\]]*Clone[^\]]*\)\]\s*pub struct PreparedCommand/u,
  );
  assert.match(
    sources.runtime,
    /route_timeout_is_unknown_and_terminal_event_projection_uses_complete_trace[\s\S]*AttemptLifecycleV1::Unknown[\s\S]*ResolutionTruth::Timeout/u,
  );
  const recoveryProof = ownedSlice(
    sources.runtime,
    'async fn retry_failover_require_observed_eligible_failure_and_remaining_budgets\\(\\)',
    '\\n    fn recovery_contract\\(',
    'M04_RECOVERY_PROOF',
  );
  for (const relation of [
    'LiveRouteState::try_new(&contract)',
    '.next_recovery(',
    'FailoverWithinSnapshot',
    'RetrySameProvider',
    'qualified_executor(',
    '.execute_read(read_request_bytes())',
  ])
    assert.ok(recoveryProof.includes(relation), `M04_RECOVERY_RELATION_${relation}`);

  const submit = ownedSlice(
    sources.runtime,
    'pub async fn submit\\(',
    '\\n    fn mark_ambiguous',
    'M05_SUBMIT',
  );
  for (const relation of [
    'command.method != self.contract.request().method',
    'command.immutable_request_digest != self.contract.request_digest().as_str()',
    'command.request_or_transaction_hash != submission.request_or_transaction_hash',
    'command.provider_profile_digest != submission.provider_profile_digest',
    'command.provider_instance_id != submission.provider_instance_id',
    'command.anchor_digest != contract_anchor_digest',
    'command.submitted_bytes_digest != hex_sha256(&submission.canonical_bytes)',
    'started_evidence_digest.is_empty()',
    'expected_acknowledgement_digest.is_empty()',
  ])
    assert.ok(submit.includes(relation), `M05_PRE_SEND_${relation}`);
  assert.ok(submit.indexOf('mark_started') < submit.indexOf('.post('), 'M05_START_BEFORE_SEND');
  assert.match(
    sources.runtime,
    /submitted_bytes_match_prepared_identity_before_any_send[\s\S]*TcpListener::bind[\s\S]*AtomicUsize/u,
  );

  const reconcile = ownedSlice(
    sources.journal,
    'pub fn reconcile\\(',
    '\\n    pub fn latest_state',
    'M09_RECONCILE',
  );
  for (const relation of [
    'evidence.provider_profile_digest != prior.provider_profile_digest',
    'evidence.provider_instance_id != prior.provider_instance_id',
    '("eth_getTransactionReceipt", "TRANSACTION_RECEIPT")',
    '("eth_getBlockByNumber", "BLOCK_HEADER")',
  ])
    assert.ok(reconcile.includes(relation), `M09_RECONCILE_${relation}`);
  for (const name of [
    'started_reopen_is_ambiguous_and_never_resubmitted',
    'governed_write_transitions_preserve_exact_bindings',
    'reconciliation_observes_only_and_never_resubmits',
  ])
    assert.match(sources.journal, new RegExp(`${name}[\\s\\S]*zero_send_counter`, 'u'));
  assert.match(
    sources.journal,
    /reconciliation_observes_only_and_never_resubmits[\s\S]*JournalState::Included[\s\S]*JournalState::Executed[\s\S]*JournalState::Finalized/u,
  );
  assert.match(
    sources.event,
    /pub\(crate\) fn terminal_read_event_kind\(witness: &RequestRouteWitnessV1\)[\s\S]*RouteOutcomeV1::Divergent[\s\S]*RoutePlanV1::HedgedSingle[\s\S]*valid_digests\.len\(\) > 1/u,
  );
  assert.match(
    sources.runtime,
    /pub\(crate\) fn terminal_event_kind\(&self\) -> EventKind \{\s*terminal_read_event_kind\(&self\.witness\)/u,
  );
  assert.match(
    executeRead,
    /match result\.terminal_event_kind\(\) \{\s*EventKind::RouteDiverged \| EventKind::RouteCompleted => Ok\(result\)/u,
  );
  assert.match(
    sources.runtime,
    /pub struct ReadExecutionResult \{\s*witness: RequestRouteWitnessV1,\s*selected_responses: BTreeMap<String, SelectedProviderResponseV1>,\s*\}/u,
  );
  assert.doesNotMatch(sources.runtime, /fn derive_outcome\(/u);
  assert.match(
    sources.execution,
    /pub fn finish_derived_read\([\s\S]*derive_terminal_outcome_draft[\s\S]*try_from_with_excluded_profiles/u,
  );
  assert.match(
    sources.temporal,
    /if winners\.len\(\) > 1 \{[\s\S]*DerivedTerminalRouteState::Divergent/u,
  );
  assert.match(
    sources.runtime,
    /shared_terminal_derivation_closes_conflicting_quorums_and_equal_time_hedges[\s\S]*QuorumIdentical[\s\S]*HedgedQuorumIdentical[\s\S]*HedgedSingle/u,
  );
  assert.doesNotMatch(sources.runtime, /_terminal_event_kind/u);
  assert.match(sources.event, /pub\(crate\) const ALL: \[Self; 7\]/u);
};

const normalizeM2SqlWhitespace = (component) => component.replace(/\s+/gu, ' ').trim();

const extractUniqueM2SqlComponent = (sql, pattern, code) => {
  const matches = [...sql.matchAll(pattern)];
  assert.equal(matches.length, 1, code);
  return normalizeM2SqlWhitespace(matches[0][0]);
};

const extractUniqueM2RustComponent = (source, pattern, code) => {
  const matches = [...source.matchAll(pattern)];
  assert.equal(matches.length, 1, code);
  return matches[0][0];
};

const extractUniqueM2SqlIfOwner = (sql, exception, code) => {
  const exceptionNeedle = `RAISE EXCEPTION '${exception}';`;
  const exceptionOffsets = [];
  for (
    let offset = sql.indexOf(exceptionNeedle);
    offset !== -1;
    offset = sql.indexOf(exceptionNeedle, offset + 1)
  ) {
    exceptionOffsets.push(offset);
  }
  assert.equal(exceptionOffsets.length, 1, code);
  const [exceptionOffset] = exceptionOffsets;
  const start = sql.lastIndexOf('\n  IF ', exceptionOffset) + 1;
  const endNeedle = '\n  END IF;';
  const end = sql.indexOf(endNeedle, exceptionOffset);
  assert.ok(start > 0 && end > exceptionOffset, code);
  const nextSibling = sql.indexOf('\n  IF ', start + 1);
  assert.ok(nextSibling === -1 || nextSibling > end, code);
  return normalizeM2SqlWhitespace(sql.slice(start, end + endNeedle.length));
};

const inspectCandidateStoreSqlLexicalBoundaries = (store, migration, runner) => {
  const lexicalCode = 'M2_STORE_SQL_LEXICAL_BOUNDARY';
  const lockCode = 'M2_PARTITION_LOCK_AUTHORITY';
  assert.doesNotMatch(store, /\\\r?\n/u, lexicalCode);
  const queries = [
    ...store.matchAll(/sqlx::query(?:_scalar)?(?:::<[^>]+>)?\(\s*r#"([\s\S]*?)"#\s*,?\s*\)/gu),
  ].map(([, sql]) => normalizeM2SqlWhitespace(sql));
  assert.equal(queries.length, 15, lexicalCode);
  assert.equal(new Set(queries).size, 15, lexicalCode);
  const fusedBoundary =
    /[a-z0-9_$)"'](?:FROM|JOIN|WHERE|VALUES|RETURNING|ON|ORDER|FOR|AND|OR|SET|IN)\b/u;
  for (const query of queries) {
    assert.doesNotMatch(query, fusedBoundary, lexicalCode);
  }
  assert.equal(
    queries.filter(
      (query) =>
        /FROM candidate\.candidate_partition\b/u.test(query) &&
        (/\bFOR UPDATE$/u.test(query) || /\bFOR UPDATE OF [^\n]*\bcp\b/u.test(query)),
    ).length,
    0,
    lockCode,
  );
  assert.equal(queries.filter((query) => query.includes('candidate.lock_partition(')).length, 0);
  for (const owner of [
    'INSERT INTO candidate.candidate_block(',
    'INSERT INTO candidate.candidate_event(',
    'INSERT INTO candidate.checkpoint(',
    'SELECT cp.candidate_partition_id,sp.source_profile_id,sp.indexer_profile_id,',
    'SELECT batch_sequence::text,state::text,range_end::text FROM candidate.checkpoint',
    "SELECT candidate_block_id,block_number::text,encode(block_hash,'hex')",
    'SELECT candidate_event_id,record_sequence::text FROM candidate.candidate_event',
    'SELECT checkpoint_id,batch_sequence::text,state::text,range_start::text,range_end::text',
    'INSERT INTO candidate.candidate_invalidation(',
    'SELECT sp.source_profile_id,sp.indexer_profile_id,sp.participant_id,',
    'SELECT projection_generation_id FROM candidate.projection_generation',
    'SELECT batch_id,batch_sequence::text,batch_digest,range_end::text,state::text',
    'SELECT last_sequence::text FROM candidate.outbox_aggregate_head',
    'SELECT candidate_partition_id,source_profile_id,plan_digest,',
    'INSERT INTO candidate.quarantine_record(',
  ]) {
    assert.equal(
      queries.filter((query) => query.startsWith(owner)).length,
      1,
      `${lexicalCode}:${owner}`,
    );
  }

  assert.doesNotMatch(
    migration,
    /candidate\.(?:register_partition|lock_partition)\s*\(/u,
    lockCode,
  );
  assert.doesNotMatch(migration, /SECURITY\s+DEFINER/iu, lockCode);
  const generationLock = queries.find((query) =>
    query.startsWith('SELECT projection_generation_id FROM candidate.projection_generation'),
  );
  assert.equal(
    generationLock,
    "SELECT projection_generation_id FROM candidate.projection_generation WHERE participant_id=$1 AND privacy_domain_id=$2 AND projection_generation_id=$3 AND state IN ('READY','ACTIVE') FOR UPDATE",
    lockCode,
  );
  const checkpointRead = queries.find((query) =>
    query.startsWith(
      'SELECT batch_id,batch_sequence::text,batch_digest,range_end::text,state::text',
    ),
  );
  assert.equal(
    checkpointRead,
    'SELECT batch_id,batch_sequence::text,batch_digest,range_end::text,state::text FROM candidate.checkpoint c WHERE c.participant_id=$1 AND c.privacy_domain_id=$2 AND c.projection_generation_id=$3 AND c.candidate_partition_id=$4 AND (c.batch_id=$5 OR c.batch_sequence=( SELECT max(latest.batch_sequence) FROM candidate.checkpoint latest WHERE latest.participant_id=$1 AND latest.privacy_domain_id=$2 AND latest.projection_generation_id=$3 AND latest.candidate_partition_id=$4 )) ORDER BY c.checkpoint_kind,c.batch_sequence,c.checkpoint_id',
    lockCode,
  );
  const durableHeadRead = queries.find((query) =>
    query.startsWith(
      'SELECT batch_sequence::text,state::text,range_end::text FROM candidate.checkpoint',
    ),
  );
  assert.doesNotMatch(checkpointRead, /FOR UPDATE/u, lockCode);
  assert.doesNotMatch(durableHeadRead, /FOR UPDATE/u, lockCode);
  assert.match(
    store,
    /lock_generation_root\([\s\S]*?registered_partition\([\s\S]*?read_partition_checkpoint_state_after_generation_lock\([\s\S]*?for block in material\.blocks\(\)[\s\S]*?for record_material in material\.records\(\)[\s\S]*?INSERT INTO candidate\.checkpoint\([\s\S]*?lock_outbox_head\(/u,
    lockCode,
  );
  assert.doesNotMatch(
    store,
    /lock_existing_append_children|pub async fn persist_batch\([\s\S]*?FROM candidate\.candidate_(?:block|event)[\s\S]*?FOR UPDATE[\s\S]*?pub async fn invalidate_reorg/u,
    lockCode,
  );
  assert.match(
    store,
    /pub async fn invalidate_reorg\([\s\S]*?lock_generation_root\([\s\S]*?FROM candidate\.candidate_partition cp[\s\S]*?let observed_head_rows = sqlx::query[\s\S]*?let block_rows = sqlx::query[\s\S]*?let event_rows = sqlx::query[\s\S]*?let checkpoint_rows = sqlx::query[\s\S]*?locked_head_matches != 1[\s\S]*?lock_outbox_head\(/u,
    lockCode,
  );
  for (const runnerOwner of [
    "to_regprocedure('candidate.register_partition(",
    "to_regprocedure('candidate.lock_partition(",
    'SECURITY_DEFINER_OR_RUNTIME_PARTITION_FUNCTION_PRESENT',
    'I06_GATE3_RUNTIME_FUNCTION_OWNERSHIP_INVALID',
    'OPENPC_I06_GATE3_OWNER_DATABASE_URL',
    "has_table_privilege('openpc_indexer_writer','candidate.candidate_partition','INSERT')",
    "has_table_privilege('openpc_indexer_writer','candidate.candidate_partition','UPDATE')",
    "has_table_privilege('openpc_indexer_writer','candidate.candidate_partition','DELETE')",
  ]) {
    assert.ok(runner.includes(runnerOwner), `${lockCode}:${runnerOwner}`);
  }
};

const inspectGate3SchemaReferenceOwnership = (bundle) => {
  const code = 'M2_SCHEMA_REFERENCE_OWNERSHIP';
  const commonSchemaUri = extractUniqueM2SqlComponent(
    bundle.common,
    /CREATE DOMAIN openpc\.schema_uri AS text\r?\n {2}CHECK \(VALUE ~ '[^\r\n]+'\);/gu,
    code,
  );
  assert.equal(
    commonSchemaUri,
    normalizeM2SqlWhitespace(String.raw`
      CREATE DOMAIN openpc.schema_uri AS text
        CHECK (VALUE ~ '^https://schemas\.openpc\.local/[A-Za-z0-9._~!$&''()*+,;=:@%/-]+$');
    `),
    code,
  );

  const candidateSchemaReference = extractUniqueM2SqlComponent(
    bundle.migration,
    /CREATE\s+DOMAIN\s+candidate\.schema_reference\s+AS\s+text[\s\S]*?\)\s*;/giu,
    code,
  );
  assert.equal(
    candidateSchemaReference,
    normalizeM2SqlWhitespace(String.raw`
      CREATE DOMAIN candidate.schema_reference AS text
        CHECK (
          VALUE ~ '^https://schemas\.openpc\.local/[A-Za-z0-9._~!$&''()*+,;=:@%/-]+$'
          OR VALUE ~ '^https://schemas\.openpc\.local/[A-Za-z0-9._~!$&''()*+,;=:@%/-]+#/\$defs/[A-Za-z][A-Za-z0-9]*$'
        );
    `),
    code,
  );
  assert.equal(
    extractUniqueM2SqlComponent(
      bundle.migration,
      /ALTER\s+TABLE\s+candidate\.outbox_event\s+ALTER\s+COLUMN\s+schema_uri\s+TYPE\s+candidate\.schema_reference\s+USING\s+schema_uri::text::candidate\.schema_reference\s*;/giu,
      code,
    ),
    'ALTER TABLE candidate.outbox_event ALTER COLUMN schema_uri TYPE candidate.schema_reference USING schema_uri::text::candidate.schema_reference;',
    code,
  );

  const oldEmitterSignature =
    'candidate.emit_outbox_event(openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,openpc.event_type,openpc.schema_uri,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes)';
  const emitterSignature =
    'candidate.emit_outbox_event(openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,openpc.event_type,candidate.schema_reference,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes)';
  assert.equal(
    extractUniqueM2SqlComponent(
      bundle.migration,
      /DROP\s+FUNCTION\s+candidate\.emit_outbox_event\([\s\S]*?\)\s*;/giu,
      code,
    ),
    normalizeM2SqlWhitespace(`
      DROP FUNCTION candidate.emit_outbox_event(
        openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,
        openpc.event_type,openpc.schema_uri,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes
      );
    `),
    code,
  );
  const emitter = extractUniqueM2SqlComponent(
    bundle.migration,
    /CREATE\s+FUNCTION\s+candidate\.emit_outbox_event\([\s\S]*?\$\$\s*;/giu,
    code,
  );
  assert.equal(
    emitter,
    normalizeM2SqlWhitespace(`
      CREATE FUNCTION candidate.emit_outbox_event(
        p_participant_id openpc.uuid_v7,
        p_privacy_domain_id openpc.uuid_v7,
        p_aggregate_type text,
        p_aggregate_id openpc.uuid_v7,
        p_source openpc.openpc_urn,
        p_subject openpc.openpc_urn,
        p_event_type openpc.event_type,
        p_schema_uri candidate.schema_reference,
        p_correlation_id openpc.uuid_v7,
        p_causation_id openpc.uuid_v7,
        p_payload_cbor openpc.cbor_payload,
        p_payload_json jsonb,
        p_payload_digest openpc.sha256_bytes
      )
      RETURNS openpc.uuid_v7
      LANGUAGE plpgsql
      VOLATILE
      SECURITY INVOKER
      SET search_path = pg_catalog, candidate, openpc
      AS $$
      DECLARE v_sequence openpc.uint64; v_event_id openpc.uuid_v7 := uuidv7();
      BEGIN
        IF sha256(p_payload_cbor) <> p_payload_digest THEN
          RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6040-PAYLOAD-DIGEST-MISMATCH';
        END IF;
        INSERT INTO candidate.outbox_aggregate_head(participant_id, aggregate_type, aggregate_id, last_sequence)
        VALUES (p_participant_id, p_aggregate_type, p_aggregate_id, 0)
        ON CONFLICT (participant_id, aggregate_type, aggregate_id) DO NOTHING;
        SELECT last_sequence INTO v_sequence FROM candidate.outbox_aggregate_head
        WHERE participant_id = p_participant_id AND aggregate_type = p_aggregate_type AND aggregate_id = p_aggregate_id FOR UPDATE;
        IF v_sequence = 18446744073709551615::numeric THEN
          RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6041-AGGREGATE-SEQUENCE-EXHAUSTED';
        END IF;
        v_sequence := v_sequence + 1;
        UPDATE candidate.outbox_aggregate_head SET last_sequence = v_sequence, updated_at = clock_timestamp()
        WHERE participant_id = p_participant_id AND aggregate_type = p_aggregate_type AND aggregate_id = p_aggregate_id;
        INSERT INTO candidate.outbox_event(event_id, participant_id, privacy_domain_id, aggregate_type, aggregate_id, aggregate_sequence,
          source, subject, event_type, schema_uri, correlation_id, causation_id, payload_cbor, payload_json, payload_digest)
        VALUES (v_event_id, p_participant_id, p_privacy_domain_id, p_aggregate_type, p_aggregate_id, v_sequence,
          p_source, p_subject, p_event_type, p_schema_uri, p_correlation_id, p_causation_id, p_payload_cbor, p_payload_json, p_payload_digest);
        RETURN v_event_id;
      END
      $$;
    `),
    code,
  );
  assert.equal(
    (bundle.migration.match(/CREATE\s+FUNCTION\s+candidate\.emit_outbox_event\(/gu) ?? []).length,
    1,
    code,
  );
  assert.doesNotMatch(emitter, /p_schema_uri\s+openpc\.schema_uri/u, code);

  const candidateFunctionPublicRevoke =
    'REVOKE ALL ON ALL FUNCTIONS IN SCHEMA candidate FROM PUBLIC;';
  assert.equal(bundle.migration.split(candidateFunctionPublicRevoke).length - 1, 1, code);
  assert.ok(
    bundle.migration.indexOf(candidateFunctionPublicRevoke) >
      bundle.migration.lastIndexOf('CREATE FUNCTION candidate.emit_outbox_event('),
    code,
  );
  assert.equal(
    extractUniqueM2SqlComponent(
      bundle.migration,
      /GRANT\s+EXECUTE\s+ON\s+FUNCTION\s+candidate\.emit_outbox_event\([\s\S]*?\)\s+TO\s+openpc_indexer_writer\s*;/giu,
      code,
    ),
    normalizeM2SqlWhitespace(`
      GRANT EXECUTE ON FUNCTION candidate.emit_outbox_event(
        openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,
        openpc.event_type,candidate.schema_reference,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes
      ) TO openpc_indexer_writer;
    `),
    code,
  );

  const schemaReferences = [
    [
      'OBSERVED_SCHEMA',
      'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateObserved',
      2,
    ],
    [
      'CHECKPOINT_SCHEMA',
      'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCheckpointCompleted',
      1,
    ],
    [
      'INVALIDATED_SCHEMA',
      'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateInvalidated',
      1,
    ],
  ];
  for (const [constant, reference, sqlProofCount] of schemaReferences) {
    assert.equal(
      bundle.store.split(`const ${constant}: &str = "${reference}";`).length - 1,
      1,
      code,
    );
    assert.equal(bundle.sqlProof.split(reference).length - 1, sqlProofCount, code);
    assert.equal(
      bundle.asyncapi.split(`dataschema:\n              const: ${reference}`).length - 1,
      1,
      code,
    );
    assert.equal(bundle.runner.split(reference).length - 1, 1, code);
  }

  assert.equal(bundle.runner.split(emitterSignature).length - 1, 3, code);
  assert.equal(bundle.runner.split(oldEmitterSignature).length - 1, 0, code);
  assert.equal(
    extractUniqueM2SqlIfOwner(bundle.runner, 'I06_GATE3_RUNTIME_FUNCTION_PUBLIC_EXECUTE', code),
    normalizeM2SqlWhitespace(`
      IF EXISTS (
        SELECT 1
          FROM pg_proc p,
               LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) acl
         WHERE p.oid=emitter_function_oid
           AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
      ) THEN
        RAISE EXCEPTION 'I06_GATE3_RUNTIME_FUNCTION_PUBLIC_EXECUTE';
      END IF;
    `),
    code,
  );
  for (const runnerOwner of [
    "'candidate.schema_reference'::regtype",
    'PREDECESSOR_SCHEMA_DOCUMENT_URI_INCOMPATIBLE',
    'I06_GATE3_SCHEMA_REFERENCE_NEGATIVE_ACCEPTED',
    'I06_GATE3_RUNTIME_FUNCTION_PUBLIC_EXECUTE',
    'I06_GATE3_RUNTIME_FUNCTION_OWNERSHIP_INVALID',
    'p.oid=emitter_function_oid',
    "acl.grantee=0 AND acl.privilege_type='EXECUTE'",
    'p.oid=emitter_function_oid AND NOT p.prosecdef',
    "n.nspname='candidate' AND p.proname='emit_outbox_event'",
  ]) {
    assert.ok(bundle.runner.includes(runnerOwner), `${code}:${runnerOwner}`);
  }
  for (const invalidReference of [
    'https://schemas.openpc.local/event-payloads.schema.json#/$defs/9Invalid',
    'https://schemas.example.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateObserved',
    'https://schemas.openpc.local/event-payloads.schema.json#/IndexerProjectionCandidateObserved',
  ]) {
    assert.equal(bundle.runner.split(invalidReference).length - 1, 1, code);
  }
  assert.equal(bundle.runner.split('p.oid=emitter_function_oid').length - 1, 4, code);
};

const inspectSqlAssertionStructure = (source) => {
  const sql = source.replace(/\/\*[\s\S]*?\*\//gu, ' ').replace(/--[^\r\n]*/gu, ' ');

  const table = extractUniqueM2SqlComponent(
    sql,
    /CREATE\s+TEMP\s+TABLE\s+i06_gate3_assertion\s*\([\s\S]*?\)\s+ON\s+COMMIT\s+PRESERVE\s+ROWS\s*;/giu,
    'M2_SQL_ASSERTION_PRIMARY_KEY',
  );
  assert.equal(
    table,
    'CREATE TEMP TABLE i06_gate3_assertion ( assertion_id text PRIMARY KEY, passed boolean NOT NULL CHECK (passed) ) ON COMMIT PRESERVE ROWS;',
    'M2_SQL_ASSERTION_PRIMARY_KEY',
  );

  const assertionFunction = extractUniqueM2SqlComponent(
    sql,
    /CREATE\s+FUNCTION\s+pg_temp\.i06_assert\([\s\S]*?\$\$\s*;/giu,
    'M2_SQL_ASSERTION_FUNCTION',
  );
  assert.equal(
    assertionFunction,
    normalizeM2SqlWhitespace(`
      CREATE FUNCTION pg_temp.i06_assert(p_assertion_id text, p_passed boolean)
      RETURNS void LANGUAGE plpgsql AS $$
      BEGIN
        IF p_assertion_id !~ '^I06-G3-M(12|13|14|15)-I[0-9]{2}-(P|N-)[A-Z0-9-]*$'
           OR p_assertion_id LIKE '%...%' OR NOT COALESCE(p_passed,false) THEN
          RAISE EXCEPTION 'I06_GATE3_ASSERTION_FAILED|%', p_assertion_id;
        END IF;
        INSERT INTO pg_temp.i06_gate3_assertion(assertion_id,passed)
        VALUES (p_assertion_id,true);
      END
      $$;
    `),
    'M2_SQL_ASSERTION_FUNCTION',
  );

  const rejectionFunction = extractUniqueM2SqlComponent(
    sql,
    /CREATE\s+FUNCTION\s+pg_temp\.i06_reject\([\s\S]*?\$\$\s*;/giu,
    'M2_SQL_REJECTION_DIAGNOSTICS',
  );
  assert.equal(
    rejectionFunction,
    normalizeM2SqlWhitespace(`
      CREATE FUNCTION pg_temp.i06_reject(
        p_assertion_id text,
        p_statement text,
        p_expected_sqlstate text,
        p_expected_message text,
        p_expected_detail text
      )
      RETURNS void LANGUAGE plpgsql AS $$
      DECLARE
        rejected boolean := false;
        actual_sqlstate text;
        actual_message text;
        actual_detail text;
      BEGIN
        BEGIN
          EXECUTE p_statement;
        EXCEPTION WHEN OTHERS THEN
          rejected := true;
          GET STACKED DIAGNOSTICS
            actual_sqlstate = RETURNED_SQLSTATE,
            actual_message = MESSAGE_TEXT,
            actual_detail = PG_EXCEPTION_DETAIL;
          IF actual_sqlstate IS DISTINCT FROM p_expected_sqlstate
             OR actual_message IS DISTINCT FROM p_expected_message
             OR NULLIF(actual_detail,'') IS DISTINCT FROM NULLIF(p_expected_detail,'') THEN
            RAISE EXCEPTION USING
              MESSAGE = 'I06_GATE3_DATABASE_RESULT_MISMATCH|' || p_assertion_id,
              DETAIL = format(
                'expected=%s/%s/%s actual=%s/%s/%s',
                p_expected_sqlstate,p_expected_message,p_expected_detail,
                actual_sqlstate,actual_message,actual_detail
              );
          END IF;
        END;
        IF NOT rejected THEN
          RAISE EXCEPTION 'I06_GATE3_DATABASE_RESULT_MISMATCH|%|expected rejection|actual=success',
            p_assertion_id;
        END IF;
        PERFORM pg_temp.i06_assert(p_assertion_id,rejected);
      END
      $$;
    `),
    'M2_SQL_REJECTION_DIAGNOSTICS',
  );

  const diagnosticRejectCalls = [
    ...sql.matchAll(
      /pg_temp\.i06_reject\(\s*'[^']+'\s*,\s*\$sql\$[\s\S]*?\$sql\$\s*,\s*'(?:P0001|42501)'\s*,\s*'[^']+'\s*,\s*'[^']*'\s*\)/gu,
    ),
  ];
  assert.equal(diagnosticRejectCalls.length, 22, 'M2_SQL_REJECTION_DIAGNOSTICS');

  const sqlIds = [...sql.matchAll(/pg_temp\.i06_(?:assert|reject)\(\s*'([^']+)'/gu)].map(
    ([, id]) => id,
  );
  assert.equal(new Set(sqlIds).size, sqlIds.length, 'M2_SQL_ID_UNIQUE');
  assert.equal(sqlIds.length, 29, 'M2_SQL_ID_SET');
  assert.deepEqual(sorted(sqlIds), sorted(SQL_DATABASE_IDS), 'M2_SQL_ID_SET');

  const terminalGuard = extractUniqueM2SqlComponent(
    sql,
    /DO\s+\$assertion_count\$[\s\S]*?\$assertion_count\$\s*;/giu,
    'M2_SQL_TERMINAL_COUNT_VALUE',
  );
  const terminalParts = terminalGuard.match(
    /^DO \$assertion_count\$ BEGIN IF \((.+?)\) <> ([0-9]+) THEN RAISE EXCEPTION 'I06_GATE3_ASSERTION_COUNT_MISMATCH\|%', \((.+?)\); END IF; END \$assertion_count\$;$/u,
  );
  assert.ok(terminalParts, 'M2_SQL_TERMINAL_COUNT_VALUE');
  const expectedFilteredCount = 'SELECT count(*) FROM pg_temp.i06_gate3_assertion WHERE passed';
  assert.equal(terminalParts[1], expectedFilteredCount, 'M2_SQL_TERMINAL_COUNT_FILTER');
  assert.equal(terminalParts[2], '29', 'M2_SQL_TERMINAL_COUNT_VALUE');
  assert.equal(terminalParts[3], expectedFilteredCount, 'M2_SQL_TERMINAL_COUNT_FILTER');
  assert.equal(
    terminalGuard,
    `DO $assertion_count$ BEGIN IF (${expectedFilteredCount}) <> 29 THEN RAISE EXCEPTION 'I06_GATE3_ASSERTION_COUNT_MISMATCH|%', (${expectedFilteredCount}); END IF; END $assertion_count$;`,
    'M2_SQL_TERMINAL_COUNT_VALUE',
  );

  const countTransport = extractUniqueM2SqlComponent(
    sql,
    /SELECT\s+'I06_GATE3_ASSERTION_COUNT\|[^']*'[\s\S]*?;/giu,
    'M2_SQL_COUNT_DYNAMIC',
  );
  const countTransportParts = countTransport.match(
    /^SELECT 'I06_GATE3_ASSERTION_COUNT\|([^|']+)\|'\|\|(.+?)\|\|'\|PASS' FROM ([a-z0-9_.]+);$/iu,
  );
  assert.ok(countTransportParts, 'M2_SQL_COUNT_DYNAMIC');
  assert.equal(countTransportParts[1], 'SQL_DATABASE', 'M2_SQL_COUNT_OWNER');
  assert.equal(countTransportParts[2], 'count(*)', 'M2_SQL_COUNT_DYNAMIC');
  assert.equal(
    countTransportParts[3],
    'pg_temp.i06_gate3_assertion',
    'M2_SQL_TERMINAL_COUNT_SOURCE',
  );

  const assertionTransport = extractUniqueM2SqlComponent(
    sql,
    /SELECT\s+'I06_GATE3_ASSERTION\|[^']*'[\s\S]*?ORDER\s+BY\s+assertion_id\s*;/giu,
    'M2_SQL_ASSERTION_TRANSPORT',
  );
  assert.equal(
    assertionTransport,
    "SELECT 'I06_GATE3_ASSERTION|SQL_DATABASE|'||assertion_id||'|PASS' FROM pg_temp.i06_gate3_assertion ORDER BY assertion_id;",
    'M2_SQL_ASSERTION_TRANSPORT',
  );
  return sqlIds;
};

const inspectSqlProofCompositeIdentity = (sqlProof) => {
  const code = 'M2_SQL_PROOF_COMPOSITE_IDENTITY';
  const sql = sqlProof.replace(/\/\*[\s\S]*?\*\//gu, ' ').replace(/--[^\r\n]*/gu, ' ');
  const generation = '018f47a5-4a58-7b21-8f3a-555555555555';
  const primaryWhere =
    "participant_id='018f47a5-4a58-7b21-8f3a-111111111111' AND privacy_domain_id='018f47a5-4a58-7b21-8f3a-222222222222' AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555' AND source_profile_id='018f47a5-4a58-7b21-8f3a-333333333333' AND source_id='source' AND partition_id='partition'";
  const primaryScalar = `SELECT candidate_partition_id FROM candidate.candidate_partition WHERE ${primaryWhere}`;
  const positive = extractUniqueM2SqlComponent(
    sql,
    /DO\s+\$positive\$[\s\S]*?\$positive\$\s*;/giu,
    code,
  );
  assert.ok(
    positive.includes(
      `SELECT count(*) INTO partition_match_count FROM candidate.candidate_partition WHERE ${primaryWhere}; IF partition_match_count <> 1 THEN RAISE EXCEPTION 'I06_GATE3_PRIMARY_PARTITION_IDENTITY_COUNT|%', partition_match_count; END IF;`,
    ),
    code,
  );
  assert.ok(
    positive.includes(
      `SELECT candidate_partition_id INTO STRICT partition_uuid FROM candidate.candidate_partition WHERE ${primaryWhere};`,
    ),
    code,
  );
  assert.doesNotMatch(
    positive,
    /SELECT candidate_partition_id FROM candidate\.candidate_partition WHERE source_id='source' AND partition_id='partition'/u,
    code,
  );
  const crossTenantJoin = extractUniqueM2SqlComponent(
    sql,
    /SELECT\s+pg_temp\.i06_assert\('I06-G3-M12-I07-N-CROSS-TENANT'[\s\S]*?\)\s*\);/giu,
    code,
  );
  assert.ok(
    crossTenantJoin.includes(
      "FROM candidate.candidate_partition cp JOIN candidate.outbox_event oe ON oe.aggregate_type='candidate-partition' AND oe.aggregate_id=cp.candidate_partition_id WHERE cp.participant_id <> oe.participant_id OR cp.privacy_domain_id <> oe.privacy_domain_id",
    ),
    code,
  );
  assert.doesNotMatch(crossTenantJoin, /USING\s*\(\s*candidate_partition_id\s*\)/iu, code);
  for (const [recordId, owner] of [
    ['record-1-1', 'candidate_one_uuid'],
    ['record-1-2', 'candidate_two_uuid'],
  ]) {
    assert.ok(
      positive.includes(
        `SELECT candidate_event_id INTO STRICT ${owner} FROM candidate.candidate_event WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}' AND record_id='${recordId}';`,
      ),
      code,
    );
  }
  for (const relation of [
    'SELECT ci.candidate_invalidation_id,ci.evidence_digest INTO STRICT invalidation_uuid,invalidation_evidence_digest FROM candidate.candidate_invalidation ci JOIN candidate.candidate_partition cp ON cp.candidate_partition_id=ci.candidate_partition_id JOIN candidate.outbox_event oe',
    "oe.aggregate_type='candidate-partition' AND oe.aggregate_id=ci.candidate_partition_id AND oe.aggregate_sequence=5 AND oe.event_type='io.openpc.indexer.projection.candidate.invalidated.v1' AND oe.payload_json->>'invalidationId'=ci.candidate_invalidation_id::text",
    `cp.participant_id='018f47a5-4a58-7b21-8f3a-111111111111' AND cp.privacy_domain_id='018f47a5-4a58-7b21-8f3a-222222222222' AND cp.projection_generation_id='${generation}' AND cp.source_profile_id='018f47a5-4a58-7b21-8f3a-333333333333' AND cp.source_id='source' AND cp.partition_id='partition'`,
    `ci.projection_generation_id='${generation}' AND ci.affected_start=8 AND ci.affected_end=20`,
    "ci.old_chain_id='1' AND ci.new_chain_id='1' AND ci.old_genesis_hash=decode(repeat('01',32),'hex') AND ci.new_genesis_hash=decode(repeat('01',32),'hex') AND ci.old_network_id='openpc-local' AND ci.new_network_id='openpc-local'",
    "ci.old_selector_kind='PINNED' AND ci.new_selector_kind='PINNED' AND ci.old_block_number=8 AND ci.new_block_number=8 AND ci.old_block_hash=decode(repeat('08',32),'hex') AND ci.new_block_hash=decode(repeat('fe',32),'hex') AND NOT ci.old_pending_authorized AND NOT ci.new_pending_authorized;",
  ]) {
    assert.ok(positive.includes(relation), `${code}:invalidation-owner:${relation}`);
  }
  for (const relation of [
    `FROM candidate.candidate_block WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}'`,
    `FROM candidate.candidate_event WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}'`,
    `FROM candidate.checkpoint WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}'`,
    `FROM candidate.candidate_event WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}' AND state='REMOVED' AND removed_at IS NOT NULL`,
    `FROM candidate.candidate_invalidation WHERE candidate_invalidation_id=invalidation_uuid AND candidate_partition_id=partition_uuid AND projection_generation_id='${generation}' AND affected_start=8 AND affected_end=20`,
    `payload_json->>'candidateDigest'='sha256:'||encode((SELECT normalized_digest FROM candidate.candidate_event WHERE candidate_event_id=candidate_one_uuid AND candidate_partition_id=partition_uuid AND projection_generation_id='${generation}'),'hex') AND payload_json->>'sourceCursorDigest'='sha256:'||encode((SELECT position_digest FROM candidate.checkpoint WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}' AND batch_id='batch-1' AND batch_sequence=1),'hex')`,
    `payload_json->>'candidateDigest'='sha256:'||encode((SELECT normalized_digest FROM candidate.candidate_event WHERE candidate_event_id=candidate_two_uuid AND candidate_partition_id=partition_uuid AND projection_generation_id='${generation}'),'hex') AND payload_json->>'sourceCursorDigest'='sha256:'||encode((SELECT position_digest FROM candidate.checkpoint WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}' AND batch_id='batch-1' AND batch_sequence=1),'hex')`,
    `FROM candidate.candidate_event WHERE candidate_partition_id=partition_uuid AND projection_generation_id='${generation}'`,
  ]) {
    assert.ok(positive.includes(relation), `${code}:${relation}`);
  }
  for (const sequence of [1, 2, 3, 4]) {
    assert.ok(
      positive.includes(
        `FROM candidate.outbox_event WHERE aggregate_type='candidate-partition' AND aggregate_id=partition_uuid AND aggregate_sequence=${sequence}`,
      ),
      `${code}:outbox:${sequence}`,
    );
  }

  const mutationDo = extractUniqueM2SqlComponent(
    sql,
    /DO\s+\$negative\$[\s\S]*?\$negative\$\s*;/giu,
    code,
  );
  assert.ok(
    mutationDo.includes(
      `SELECT candidate_partition_id INTO STRICT partition_uuid FROM candidate.candidate_partition WHERE ${primaryWhere};`,
    ),
    code,
  );
  for (const target of [
    "'candidate.candidate_block.'||mutation",
    "'candidate.candidate_event.'||mutation",
    "'candidate.checkpoint.'||mutation",
    'SELECT candidate_block_id INTO STRICT block_uuid',
    "block_number=8 AND block_hash=decode(repeat('08',32),'hex')",
    'SELECT ci.candidate_invalidation_id INTO STRICT invalidation_uuid',
    'oe.aggregate_sequence=5',
    "record_kind=''EVENT_LOG'' AND record_id=''record-1-1''",
    "batch_id=''batch-2'' AND batch_sequence=2",
    "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.candidate_block'",
    "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.candidate_event'",
    "'P0001','DATA-6206-CHECKPOINT-TRANSITION-INVALID',''",
    "'42501','permission denied for table projection_profile',''",
    "'candidate.source_profile.qualified-referent-runtime-mutation'",
    "'42501','permission denied for table source_profile',''",
    'I06_GATE3_SOURCE_PROFILE_RUNTIME_MUTATION_EFFECT',
    "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.outbox_event'",
    "'42501','permission denied for table candidate_invalidation',''",
  ]) {
    assert.ok(mutationDo.includes(target), `${code}:${target}`);
  }
  assert.equal(
    (mutationDo.match(/pg_temp\.i06_require_exact_rejection\(/gu) ?? []).length,
    10,
    code,
  );
  assert.doesNotMatch(mutationDo, /EXCEPTION WHEN OTHERS THEN rejected := true/iu, code);
  assert.ok(
    mutationDo.includes(
      "'UPDATE candidate.candidate_block SET %s WHERE candidate_block_id=%L::uuid AND candidate_partition_id=%L::uuid AND projection_generation_id=%L::uuid'",
    ),
    code,
  );
  assert.ok(
    mutationDo.includes(
      "'UPDATE candidate.candidate_invalidation SET evidence_digest=decode(repeat(''ef'',32),''hex'') WHERE candidate_invalidation_id=%L::uuid AND candidate_partition_id=%L::uuid AND projection_generation_id=%L::uuid'",
    ),
    code,
  );
  const candidateEventMutationLoop = extractUniqueM2SqlComponent(
    mutationDo,
    /FOREACH\s+mutation\s+IN\s+ARRAY\s+ARRAY\[\s*'candidate_partition_id=''018f47a5-4a58-7b21-8f3a-d20000000001''::uuid'[^]*?END\s+LOOP\s*;/giu,
    code,
  );
  assert.ok(
    candidateEventMutationLoop.includes(
      "'UPDATE candidate.candidate_event SET %s WHERE candidate_partition_id=%L::uuid AND projection_generation_id=%L::uuid AND record_kind=''EVENT_LOG'' AND record_id=''record-1-1'''",
    ),
    code,
  );

  const exactRejectTargets = [
    [
      'I06-G3-M14-I11-N-BLOCK-ID',
      'candidate.candidate_block',
      "block_number=8 AND block_hash=decode(repeat('08',32),'hex')",
    ],
    [
      'I06-G3-M14-I11-N-BLOCK-HASH',
      'candidate.candidate_block',
      "block_number=8 AND block_hash=decode(repeat('08',32),'hex')",
    ],
    [
      'I06-G3-M14-I11-N-PARENT-HASH',
      'candidate.candidate_block',
      "block_number=8 AND block_hash=decode(repeat('08',32),'hex')",
    ],
    [
      'I06-G3-M14-I13-N-EVENT-ID',
      'candidate.candidate_event',
      "record_kind='EVENT_LOG' AND record_id='record-1-1'",
    ],
    [
      'I06-G3-M14-I14-N-IMMUTABILITY',
      'candidate.candidate_event',
      "record_kind='EVENT_LOG' AND record_id='record-1-1'",
    ],
    [
      'I06-G3-M14-I15-N-CHECKPOINT-ID',
      'candidate.checkpoint',
      "batch_id='batch-2' AND batch_sequence=2",
    ],
    [
      'I06-G3-M14-I15-N-POSITION-CBOR',
      'candidate.checkpoint',
      "batch_id='batch-2' AND batch_sequence=2",
    ],
    [
      'I06-G3-M14-I15-N-POSITION-DIGEST',
      'candidate.checkpoint',
      "batch_id='batch-2' AND batch_sequence=2",
    ],
    [
      'I06-G3-M14-I15-N-IMMUTABILITY',
      'candidate.checkpoint',
      "batch_id='batch-2' AND batch_sequence=2",
    ],
  ];
  for (const [assertionId, table, rowOwner] of exactRejectTargets) {
    const call = extractUniqueM2SqlComponent(
      sql,
      new RegExp(String.raw`SELECT\s+pg_temp\.i06_reject\('${assertionId}'[\s\S]*?\);`, 'giu'),
      code,
    );
    assert.ok(call.includes(`UPDATE ${table} SET`), code);
    assert.ok(call.includes(`candidate_partition_id=(${primaryScalar})`), code);
    assert.ok(call.includes(`projection_generation_id='${generation}'`), code);
    assert.ok(call.includes(rowOwner), code);
  }
  for (const assertionId of [
    'I06-G3-M14-I18-N-EVENT-ID',
    'I06-G3-M14-I18-N-PAYLOAD-CBOR',
    'I06-G3-M14-I18-N-PAYLOAD-DIGEST',
  ]) {
    const call = extractUniqueM2SqlComponent(
      sql,
      new RegExp(String.raw`SELECT\s+pg_temp\.i06_reject\('${assertionId}'[\s\S]*?\);`, 'giu'),
      code,
    );
    assert.ok(call.includes("WHERE aggregate_type='candidate-partition'"), code);
    assert.ok(call.includes(`aggregate_id=(${primaryScalar})`), code);
    assert.ok(call.includes('aggregate_sequence=5'), code);
    assert.ok(
      call.includes("event_type='io.openpc.indexer.projection.candidate.invalidated.v1'"),
      code,
    );
  }

  const invalidationJoin = extractUniqueM2SqlComponent(
    sql,
    /SELECT\s+pg_temp\.i06_assert\('I06-G3-M15-I21-N-INVALIDATION-ID'[\s\S]*?\)\s*\);/giu,
    code,
  );
  for (const relation of [
    "ON oe.aggregate_type='candidate-partition'",
    'oe.aggregate_id=ci.candidate_partition_id',
    'oe.aggregate_sequence=5',
    "oe.payload_json->>'invalidationId'=ci.candidate_invalidation_id::text",
    `ci.candidate_partition_id=(${primaryScalar})`,
    `ci.projection_generation_id='${generation}'`,
    'ci.affected_start=8 AND ci.affected_end=20',
    'ci.old_block_number=8 AND ci.new_block_number=8',
    "ci.old_block_hash=decode(repeat('08',32),'hex')",
    "ci.new_block_hash=decode(repeat('fe',32),'hex')",
    "oe.payload_json->>'reorgEvidenceDigest'='sha256:'||encode(ci.evidence_digest,'hex')",
  ]) {
    assert.ok(invalidationJoin.includes(relation), `${code}:${relation}`);
  }
  assert.doesNotMatch(
    invalidationJoin,
    /ON oe\.event_type='io\.openpc\.indexer\.projection\.candidate\.invalidated\.v1'\s+WHERE oe\.payload_json/u,
    code,
  );
};

const inspectProofOracleOwnership = (rustProof, sqlProof, store, migration) => {
  inspectSqlProofCompositeIdentity(sqlProof);
  const projectionPlan = extractUniqueM2RustComponent(
    rustProof,
    /fn projection_plan\(\) -> ProjectionPlanV1 \{[\s\S]*?\n\}(?=\n\nfn anchor\()/gu,
    'M2_RUST_RANGE_PARTITION',
  );
  const primaryPartition = extractUniqueM2RustComponent(
    projectionPlan,
    /ProjectionPartitionV1 \{\s*partition_id: "partition"\.into\(\),\s*source_id: "source"\.into\(\),\s*range: SourceRangeV1 \{\s*start: 1,\s*end: RangeEndV1::Inclusive\(30\),\s*\},\s*state: PartitionState::Complete,\s*finality_digest: d\("finality"\),\s*checkpoint_digest: d\("checkpoint"\),\s*\}/gu,
    'M2_RUST_RANGE_PARTITION',
  );
  assert.equal(
    normalizeM2SqlWhitespace(primaryPartition),
    'ProjectionPartitionV1 { partition_id: "partition".into(), source_id: "source".into(), range: SourceRangeV1 { start: 1, end: RangeEndV1::Inclusive(30), }, state: PartitionState::Complete, finality_digest: d("finality"), checkpoint_digest: d("checkpoint"), }',
    'M2_RUST_RANGE_PARTITION',
  );
  const otherPartition = extractUniqueM2RustComponent(
    projectionPlan,
    /ProjectionPartitionV1 \{\s*partition_id: "other-partition"\.into\(\),\s*source_id: "other-source"\.into\(\),\s*range: SourceRangeV1 \{\s*start: [0-9]+,\s*end: RangeEndV1::Inclusive\(40\),\s*\},\s*state: PartitionState::Complete,\s*finality_digest: d\("finality"\),\s*checkpoint_digest: d\("checkpoint-other"\),\s*\}/gu,
    'M2_RUST_RANGE_PARTITION',
  );
  assert.equal(
    normalizeM2SqlWhitespace(otherPartition),
    'ProjectionPartitionV1 { partition_id: "other-partition".into(), source_id: "other-source".into(), range: SourceRangeV1 { start: 31, end: RangeEndV1::Inclusive(40), }, state: PartitionState::Complete, finality_digest: d("finality"), checkpoint_digest: d("checkpoint-other"), }',
    'M2_RUST_RANGE_PARTITION',
  );
  const sourceRange = extractUniqueM2RustComponent(
    rustProof,
    /fn source_range\(\) -> SourceRangeV1 \{\s*SourceRangeV1 \{\s*start: 1,\s*end: RangeEndV1::Inclusive\(40\),\s*\}\s*\}/gu,
    'M2_RUST_RANGE_PARTITION',
  );
  assert.equal(
    normalizeM2SqlWhitespace(sourceRange),
    'fn source_range() -> SourceRangeV1 { SourceRangeV1 { start: 1, end: RangeEndV1::Inclusive(40), } }',
    'M2_RUST_RANGE_PARTITION',
  );
  const otherBatch = extractUniqueM2RustComponent(
    rustProof,
    /let mut other_batch = batch\([^)]+\);/gu,
    'M2_RUST_RANGE_PARTITION',
  );
  assert.equal(
    normalizeM2SqlWhitespace(otherBatch),
    'let mut other_batch = batch(1, 31, 35, "other-batch", "GENESIS");',
    'M2_RUST_RANGE_PARTITION',
  );

  const variantOwner = extractUniqueM2RustComponent(
    rustProof,
    /fn variant_mismatch_material\([\s\S]*?\n\}(?=\n\nfn admit_common_baseline\()/gu,
    'M2_RUST_VARIANT_OWNER',
  );
  assert.equal(
    normalizeM2SqlWhitespace(variantOwner),
    normalizeM2SqlWhitespace(`
      fn variant_mismatch_material(
          profile: &ClientIndexerProfileV1,
          plan: &ProjectionPlanV1,
          batch: &CandidateProjectionBatchV1,
          binding: &CandidatePersistenceBinding,
      ) -> Result<CandidateBatchMaterialV1, CandidateStoreError> {
          let mut records = record_materials(batch);
          records[0].identity = CandidateRecordIdentityV1::StateCall {
              target_address: "44".repeat(20),
              call_parameter_digest: d("variant-only-call-parameters"),
          };
          CandidateBatchMaterialV1::try_new(
              (profile, plan, batch, binding),
              vec![block_observation(profile, &batch.records[0])],
              records,
              false,
          )
      }
    `),
    'M2_RUST_VARIANT_OWNER',
  );

  const candidateErrorFunction = extractUniqueM2RustComponent(
    rustProof,
    /fn require_candidate_error<T>\([\s\S]*?\n\}(?=\n\nfn require_outcome\()/gu,
    'M2_RUST_CANDIDATE_ERROR_TYPED_RESULT',
  );
  assert.equal(
    (candidateErrorFunction.match(/I06_GATE3_TYPED_RESULT_MISMATCH/gu) ?? []).length,
    1,
    'M2_RUST_CANDIDATE_ERROR_TYPED_RESULT',
  );
  const outcomeFunction = extractUniqueM2RustComponent(
    rustProof,
    /fn require_outcome\([\s\S]*?\n\}(?=\n\nfn require_missing_field\()/gu,
    'M2_RUST_OUTCOME_TYPED_RESULT',
  );
  assert.equal(
    (outcomeFunction.match(/I06_GATE3_TYPED_RESULT_MISMATCH/gu) ?? []).length,
    1,
    'M2_RUST_OUTCOME_TYPED_RESULT',
  );
  const registerPartitionOwner = extractUniqueM2RustComponent(
    rustProof,
    /let registered = store[\s\S]*?\n {4}\}(?=\n {4}let mut insufficient_block)/gu,
    'M2_RUST_REGISTER_TYPED_RESULT',
  );
  assert.match(
    registerPartitionOwner,
    /Ok\(\(\)\) => proof\.prove\("I06-G3-M12-I01-P", true\)\?/u,
    'M2_RUST_REGISTER_TYPED_RESULT',
  );
  assert.match(
    registerPartitionOwner,
    /I06_GATE3_TYPED_RESULT_MISMATCH\|I06-G3-M12-I01-P\|expected=Ok\(\(\)\)\|actual=Err\(\{error:\?\}\)/u,
    'M2_RUST_REGISTER_TYPED_RESULT',
  );
  assert.doesNotMatch(
    registerPartitionOwner,
    /proof\.prove\("I06-G3-M12-I01-P",[^;]*\.is_ok\(\)/u,
    'M2_RUST_REGISTER_TYPED_RESULT',
  );
  assert.match(rustProof, /I06_GATE3_PRODUCT_SNAPSHOT_MISMATCH/u);
  assert.match(rustProof, /expected_missing=\{field\}\|actual=\{error\}/u);
  assert.match(rustProof, /expected=23514\/projection_profile_identity_closed/u);
  for (const mutation of [
    'EventTypeMissing',
    'EventAddressMissing',
    'NonEventTypePresent',
    'NonEventAddressPresent',
  ]) {
    assert.match(rustProof, new RegExp(`ProjectionIdentityMutation::${mutation}`, 'u'));
  }
  const sourceOwnerHelper = extractUniqueM2RustComponent(
    rustProof,
    /fn qualified_source_profile_owner_for_class\([\s\S]*?\n\}(?=\n\nasync fn prove_projection_identity_constraint\()/gu,
    'M2_PROJECTION_IDENTITY_SOURCE_OWNER',
  );
  for (const relation of [
    'if data_class == "EVENT_LOG"',
    'return Ok(PRIMARY_CONTRACT)',
    'CLASS_CONTRACTS',
    '(*candidate_class == data_class).then_some(*ids)',
  ]) {
    assert.equal(
      sourceOwnerHelper.includes(relation),
      true,
      `M2_PROJECTION_IDENTITY_SOURCE_OWNER:${relation}`,
    );
  }
  const projectionIdentityOwner = extractUniqueM2RustComponent(
    rustProof,
    /async fn prove_projection_identity_constraint\([\s\S]*?\n\}(?=\n\nfn take_exactly_one\()/gu,
    'M2_PROJECTION_IDENTITY_SOURCE_OWNER',
  );
  for (const relation of [
    'let source_owner = qualified_source_profile_owner_for_class(data_class)?',
    "SELECT participant_id=$2 AND privacy_domain_id=$3 AND state='QUALIFIED' FROM candidate.source_profile WHERE source_profile_id=$1",
    '.bind(uuid(source_owner.source_profile))',
    'I06_GATE3_PROJECTION_IDENTITY_SOURCE_OWNER_MISMATCH',
  ]) {
    assert.equal(
      projectionIdentityOwner.includes(relation),
      true,
      `M2_PROJECTION_IDENTITY_SOURCE_OWNER:${relation}`,
    );
  }
  assert.equal(
    (projectionIdentityOwner.match(/\.bind\(uuid\(source_owner\.source_profile\)\)/gu) ?? [])
      .length,
    2,
    'M2_PROJECTION_IDENTITY_SOURCE_OWNER',
  );
  assert.doesNotMatch(
    projectionIdentityOwner,
    /INSERT INTO candidate\.source_profile|profile_cbor|source_digest|c20000000001/u,
    'M2_PROJECTION_IDENTITY_SOURCE_OWNER',
  );
  assert.equal(
    (rustProof.match(/INSERT INTO candidate\.source_profile/gu) ?? []).length,
    1,
    'M2_PROJECTION_IDENTITY_SOURCE_OWNER',
  );
  assert.doesNotMatch(
    rustProof,
    /INSERT INTO candidate\.source_profile[\s\S]*?ON CONFLICT/u,
    'M2_PROJECTION_IDENTITY_SOURCE_OWNER',
  );
  for (const relation of [
    '(8, 7)',
    '(8, 10)',
    '(8, 21)',
    'reorg_invalid_without_recording(store, database_url, &short_range)',
    'reorg_invalid_without_recording(store, database_url, &oversized_range)',
    'malformed_range_rejected && short_range_rejected && oversized_range_rejected',
  ]) {
    assert.ok(rustProof.includes(relation), `M2_REORG_DURABLE_TAIL_RANGE:${relation}`);
  }

  const proofSql = sqlProof.replace(/\/\*[\s\S]*?\*\//gu, ' ').replace(/--[^\r\n]*/gu, ' ');
  const callerUuidAssertion = extractUniqueM2SqlComponent(
    proofSql,
    /SELECT\s+pg_temp\.i06_assert\('I06-G3-M15-I20-N-CALLER-UUID'[\s\S]*?\)\s*\);/giu,
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  assert.equal(
    callerUuidAssertion,
    "SELECT pg_temp.i06_assert('I06-G3-M15-I20-N-CALLER-UUID', ( SELECT pg_get_expr(def.adbin,def.adrelid)='uuidv7()' FROM pg_attribute attribute JOIN pg_attrdef def ON def.adrelid=attribute.attrelid AND def.adnum=attribute.attnum WHERE attribute.attrelid='candidate.candidate_invalidation'::regclass AND attribute.attname='candidate_invalidation_id' ));",
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  assert.doesNotMatch(
    callerUuidAssertion,
    /has_column_privilege\([^\n]*candidate_invalidation_id/iu,
    'M2_INVALIDATION_DB_UUID_OWNER',
  );

  const reorgInput = extractUniqueM2RustComponent(
    store,
    /pub struct ReorgInvalidation \{[\s\S]*?\n\}/gu,
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  assert.equal(
    normalizeM2SqlWhitespace(reorgInput),
    'pub struct ReorgInvalidation { binding: CandidatePersistenceBinding, source_id: String, partition_id: String, observation_profile_cbor: Vec<u8>, observation_plan_cbor: Vec<u8>, old_anchor: ChainReadAnchorV1, new_anchor: ChainReadAnchorV1, affected_start: u64, affected_end: u64, evidence_digest: String, observation_method: String, observation_data_class: String, }',
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  assert.doesNotMatch(reorgInput, /candidate_invalidation_id/u, 'M2_INVALIDATION_DB_UUID_OWNER');
  const storeInsert = extractUniqueM2RustComponent(
    store,
    /r#"INSERT INTO candidate\.candidate_invalidation\([\s\S]*?RETURNING candidate_invalidation_id"#/gu,
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  const storeInsertValuesOffset = storeInsert.indexOf('VALUES');
  assert.ok(storeInsertValuesOffset > 0, 'M2_INVALIDATION_DB_UUID_OWNER');
  assert.doesNotMatch(
    storeInsert.slice(0, storeInsertValuesOffset),
    /candidate_invalidation_id/u,
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  assert.match(
    storeInsert,
    /^r#"INSERT INTO candidate\.candidate_invalidation\(\s*participant_id,privacy_domain_id,projection_generation_id,candidate_partition_id,[\s\S]*?evidence_digest\)\s*VALUES \(\$1,\$2,\$3,\$4,\$5::numeric,\$6::numeric,\$7,\$8,\$9,'PINNED',\$10::numeric,\$11,false,\s*\$12,\$13,\$14,'PINNED',\$15::numeric,\$16,false,\$17\) RETURNING candidate_invalidation_id"#$/u,
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  const migrationDefault = extractUniqueM2SqlComponent(
    migration,
    /candidate_invalidation_id\s+openpc\.uuid_v7\s+PRIMARY\s+KEY\s+DEFAULT\s+uuidv7\(\),/gu,
    'M2_INVALIDATION_DB_UUID_OWNER',
  );
  assert.equal(
    migrationDefault,
    'candidate_invalidation_id openpc.uuid_v7 PRIMARY KEY DEFAULT uuidv7(),',
    'M2_INVALIDATION_DB_UUID_OWNER',
  );

  const partitionCounts = extractUniqueM2SqlIfOwner(
    proofSql,
    'I06_GATE3_PARTITION_FOREIGN_KEY_COUNTS',
    'M2_SQL_CANDIDATE_EVENT_COUNT',
  );
  const partitionCountRelations = [
    ...partitionCounts.matchAll(
      /\(SELECT count\(\*\) FROM candidate\.(candidate_block|candidate_event|checkpoint) WHERE candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555'\) <> ([0-9]+)/gu,
    ),
  ].map(([, table, count]) => [table, count]);
  assert.deepEqual(
    partitionCountRelations,
    [
      ['candidate_block', '3'],
      ['candidate_event', '2'],
      ['checkpoint', '2'],
    ],
    'M2_SQL_CANDIDATE_EVENT_COUNT',
  );
  assert.equal(
    partitionCounts,
    "IF (SELECT count(*) FROM candidate.candidate_block WHERE candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555') <> 3 OR (SELECT count(*) FROM candidate.candidate_event WHERE candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555') <> 2 OR (SELECT count(*) FROM candidate.checkpoint WHERE candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555') <> 2 THEN RAISE EXCEPTION 'I06_GATE3_PARTITION_FOREIGN_KEY_COUNTS'; END IF;",
    'M2_SQL_CANDIDATE_EVENT_COUNT',
  );

  const outboxCount = extractUniqueM2SqlIfOwner(
    proofSql,
    'I06_GATE3_OUTBOX_PARTITION_IDENTITY_COUNT',
    'M2_SQL_OUTBOX_AUTHORITY_COUNT',
  );
  assert.equal(
    outboxCount,
    "IF (SELECT count(*) FROM candidate.outbox_event WHERE aggregate_type='candidate-partition' AND aggregate_id=partition_uuid AND source='urn:openpc:source-profile:018f47a5-4a58-7b21-8f3a-333333333333' AND subject=('urn:openpc:candidate-partition:'||partition_uuid)::openpc.openpc_urn AND sha256(payload_cbor)=payload_digest AND authority_eligible=false) <> 5 THEN RAISE EXCEPTION 'I06_GATE3_OUTBOX_PARTITION_IDENTITY_COUNT'; END IF;",
    'M2_SQL_OUTBOX_AUTHORITY_COUNT',
  );

  const invalidationEvent = extractUniqueM2SqlIfOwner(
    proofSql,
    'I06_GATE3_INVALIDATION_EVENT_EXACT',
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  const invalidationSequence = [...invalidationEvent.matchAll(/aggregate_sequence=([0-9]+)/gu)];
  assert.equal(invalidationSequence.length, 1, 'M2_SQL_INVALIDATION_SEQUENCE');
  assert.equal(invalidationSequence[0][1], '5', 'M2_SQL_INVALIDATION_SEQUENCE');
  const affectedIds = invalidationEvent.match(
    /payload_json->'affectedCandidateIds'=\((.+?)\) AND payload_json->>'reorgEvidenceDigest'/u,
  );
  assert.ok(affectedIds, 'M2_SQL_AFFECTED_ID_ORDER');
  assert.equal(
    normalizeM2SqlWhitespace(affectedIds[1]),
    "SELECT jsonb_agg('urn:openpc:candidate:'||candidate_event_id::text ORDER BY record_sequence,candidate_event_id) FROM candidate.candidate_event WHERE candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555'",
    'M2_SQL_AFFECTED_ID_ORDER',
  );
  assert.equal(
    invalidationEvent,
    "IF (SELECT count(*) FROM candidate.outbox_event WHERE aggregate_type='candidate-partition' AND aggregate_id=partition_uuid AND aggregate_sequence=5 AND event_type='io.openpc.indexer.projection.candidate.invalidated.v1' AND schema_uri='https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateInvalidated' AND payload_json->>'candidatePartitionId'='urn:openpc:candidate-partition:'||partition_uuid AND payload_json->>'invalidationId'=invalidation_uuid::text AND payload_json->'affectedRange'='{\"start\":\"8\",\"end\":\"20\"}'::jsonb AND payload_json->'affectedCandidateIds'=( SELECT jsonb_agg('urn:openpc:candidate:'||candidate_event_id::text ORDER BY record_sequence,candidate_event_id) FROM candidate.candidate_event WHERE candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555' ) AND payload_json->>'reorgEvidenceDigest'='sha256:'||encode(invalidation_evidence_digest,'hex') AND payload_json->>'authority'='CANDIDATE_ONLY') <> 1 THEN RAISE EXCEPTION 'I06_GATE3_INVALIDATION_EVENT_EXACT'; END IF;",
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  assert.match(
    invalidationEvent,
    /schema_uri='https:\/\/schemas\.openpc\.local\/event-payloads\.schema\.json#\/\$defs\/IndexerProjectionCandidateInvalidated'/u,
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  assert.match(
    invalidationEvent,
    /payload_json->>'candidatePartitionId'='urn:openpc:candidate-partition:'\|\|partition_uuid/u,
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  assert.match(
    invalidationEvent,
    /payload_json->>'invalidationId'=invalidation_uuid::text/u,
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  assert.match(
    invalidationEvent,
    /payload_json->>'reorgEvidenceDigest'='sha256:'\|\|encode\(invalidation_evidence_digest,'hex'\)/u,
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  assert.match(
    invalidationEvent,
    /payload_json->>'authority'='CANDIDATE_ONLY'\) <> 1/u,
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  assert.match(
    invalidationEvent,
    /event_type='io\.openpc\.indexer\.projection\.candidate\.invalidated\.v1'/u,
    'M2_SQL_INVALIDATION_SEQUENCE',
  );
  assert.match(invalidationEvent, /aggregate_sequence=5/u, 'M2_SQL_INVALIDATION_SEQUENCE');
  assert.match(
    invalidationEvent,
    /jsonb_agg\('urn:openpc:candidate:'\|\|candidate_event_id::text ORDER BY record_sequence,candidate_event_id\)/u,
    'M2_SQL_AFFECTED_ID_ORDER',
  );
};

const inspectGate3RequestContexts = (bundle) => {
  assert.match(
    bundle.common,
    /CREATE DOMAIN openpc\.action_intent_id AS text\s+CHECK \(VALUE ~ '\^ACT-\[A-Z0-9_\]\+-V\[1-9\]\[0-9\]\*\$'\);/u,
    'M2_ACTION_INTENT_DOMAIN',
  );
  assert.equal(
    (bundle.store.match(/const CANDIDATE_ACTION: &str = "ACT-CANDIDATE_WRITE-V1";/gu) ?? []).length,
    1,
    'M2_ACTION_INTENT_DOMAIN',
  );
  const storeTests = bundle.store.slice(bundle.store.indexOf('#[cfg(test)]'));
  assert.match(
    storeTests,
    /set_request_context\('PARTICIPANT',\$1,\$2,\$3,\$4,false\)[\s\S]*?\.bind\(CANDIDATE_ACTION\)/u,
    'M2_ACTION_INTENT_DOMAIN',
  );
  assert.equal(
    (bundle.rustProof.match(/const PROOF_ACTION: &str = "ACT-CANDIDATE_WRITE-V1";/gu) ?? []).length,
    1,
    'M2_ACTION_INTENT_DOMAIN',
  );
  const proofContextCalls = [
    ...bundle.rustProof.matchAll(
      /sqlx::query\(\s*"SELECT openpc\.set_request_context\('PARTICIPANT',\$1,\$2,\$3,\$4,false\)"\s*\)([\s\S]*?)\.execute/gu,
    ),
  ];
  assert.equal(proofContextCalls.length, 4, 'M2_ACTION_INTENT_DOMAIN');
  for (const [, bindings] of proofContextCalls) {
    assert.equal(
      (bindings.match(/\.bind\(PROOF_ACTION\)/gu) ?? []).length,
      1,
      'M2_ACTION_INTENT_DOMAIN',
    );
  }
  const gate3ContextOwners = [
    bundle.store,
    bundle.rustProof,
    bundle.runner,
    bundle.predecessorFixture,
    bundle.sqlProof,
  ].join('\n');
  assert.doesNotMatch(gate3ContextOwners, /ACT-CANDIDATE-WRITE-V1/u, 'M2_ACTION_INTENT_DOMAIN');
  const actionIntent = /^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u;
  for (const [owner, source, expectedCount] of [
    ['runner', bundle.runner, 1],
    ['fixture', bundle.predecessorFixture, 1],
    ['SQL proof', bundle.sqlProof, 3],
  ]) {
    const literals = [...source.matchAll(/'(ACT-[A-Z0-9_-]+-V[1-9][0-9]*)'/gu)].map(
      ([, value]) => value,
    );
    assert.equal(literals.length, expectedCount, `M2_ACTION_INTENT_DOMAIN:${owner}`);
    for (const literal of literals) {
      assert.match(literal, actionIntent, `M2_ACTION_INTENT_DOMAIN:${owner}`);
    }
  }
};

const inspectGate3RunnerStatus = (runner) => {
  assert.match(
    runner,
    /cleanup\(\) \{\s+local WORKLOAD_STATUS=\$\?\s+trap - EXIT\s+local CLEANUP_STATUS=0/u,
    'M2_RUNNER_STATUS_OWNERSHIP',
  );
  assert.equal((runner.match(/CLEANUP_STATUS=1/gu) ?? []).length, 18, 'M2_RUNNER_STATUS_OWNERSHIP');
  assert.doesNotMatch(runner, /local STATUS=\$\?/u, 'M2_RUNNER_STATUS_OWNERSHIP');
  assert.match(
    runner,
    /if \[\[ "\$\{CLEANUP_STATUS\}" -eq 0 \]\]; then\s+printf 'OWNED_RESOURCE_CLEANUP\|PASS\\n'\s+exit "\$\{WORKLOAD_STATUS\}"\s+fi\s+printf 'OWNED_RESOURCE_CLEANUP\|FAIL\\n' >&2\s+if \[\[ "\$\{WORKLOAD_STATUS\}" -eq 0 \]\]; then\s+exit 1\s+fi\s+exit "\$\{WORKLOAD_STATUS\}"/u,
    'M2_RUNNER_STATUS_OWNERSHIP',
  );
  for (const relation of [
    'readonly CARGO_TARGET_DIR="${RESOLVED_RUN_DIRECTORY}/cargo-target"',
    'readonly RESOLVED_CARGO_TARGET_DIR="$(/usr/bin/realpath --canonicalize-missing "${CARGO_TARGET_DIR}")"',
    '[[ "${RESOLVED_CARGO_TARGET_DIR}" != "${RESOLVED_RUN_DIRECTORY}/cargo-target" ]]',
    'export CARGO_TARGET_DIR',
    'TARGET_PATH="$(/usr/bin/realpath "${CARGO_TARGET_DIR}" 2>/dev/null || true)"',
    '[[ "${TARGET_PATH}" == "${RESOLVED_RUN_DIRECTORY}/cargo-target"',
    '! -L "${CARGO_TARGET_DIR}"',
    '/usr/bin/rm --recursive --force --one-file-system -- "${CARGO_TARGET_DIR}"',
    'if [[ -e "${CARGO_TARGET_DIR}" ]]; then CLEANUP_STATUS=1; fi',
    '/usr/bin/mkdir --mode=0700 "${CARGO_TARGET_DIR}"',
    'readonly -a OWNED_RUN_FILES=(',
    'RUN_FILE_PARENT="$(/usr/bin/realpath --canonicalize-missing "$(/usr/bin/dirname "${RUN_FILE}")" 2>/dev/null || true)"',
    '[[ "${RUN_FILE_PARENT}" == "${RESOLVED_RUN_DIRECTORY}"',
    '-f "${RUN_FILE}" && ! -L "${RUN_FILE}"',
    '/usr/bin/rm -- "${RUN_FILE}"',
    '/usr/bin/find "${RESOLVED_RUN_DIRECTORY}" -mindepth 1 -maxdepth 1 -print -quit',
    '/usr/bin/rmdir -- "${RESOLVED_RUN_DIRECTORY}"',
    'if [[ -e "${RESOLVED_RUN_DIRECTORY}" || -L "${RESOLVED_RUN_DIRECTORY}" ]]; then CLEANUP_STATUS=1; fi',
  ]) {
    assert.ok(runner.includes(relation), `M2_RUNNER_CARGO_TARGET_OWNERSHIP:${relation}`);
  }
  assert.ok(
    runner.indexOf('trap cleanup EXIT') <
      runner.indexOf('/usr/bin/mkdir --mode=0700 "${CARGO_TARGET_DIR}"'),
    'M2_RUNNER_CARGO_TARGET_OWNERSHIP',
  );
  assert.doesNotMatch(
    runner,
    /CARGO_TARGET_DIR="\$\{REPOSITORY_ROOT\}/u,
    'M2_RUNNER_CARGO_TARGET_OWNERSHIP',
  );
  assert.doesNotMatch(
    runner,
    /rm[^\n]*--recursive[^\n]*RESOLVED_RUN_DIRECTORY/u,
    'M2_RUNNER_EXACT_RUN_DIRECTORY_OWNERSHIP',
  );

  const readinessOwner = extractUniqueM2RustComponent(
    runner,
    /readonly POSTGRES_INIT_COMPLETE_MARKER="PostgreSQL init process complete; ready for start up\."[\s\S]*?\ndone(?=\n\nreadonly -a ADMIN_PSQL)/gu,
    'M2_RUNNER_FINAL_READINESS',
  );
  const logsOffset = readinessOwner.indexOf('docker logs "${CONTAINER_NAME}"');
  const markerOffset = readinessOwner.indexOf(
    '[[ "${POSTGRES_LOGS}" == *"${POSTGRES_INIT_COMPLETE_MARKER}"* ]]',
  );
  const readyOffset = readinessOwner.indexOf(
    'docker exec "${CONTAINER_NAME}" pg_isready -U postgres -d postgres',
  );
  assert.match(readinessOwner, /for ATTEMPT in \{1\.\.60\}; do/u, 'M2_RUNNER_FINAL_READINESS');
  assert.ok(logsOffset >= 0, 'M2_RUNNER_FINAL_READINESS');
  assert.ok(markerOffset > logsOffset, 'M2_RUNNER_FINAL_READINESS');
  assert.ok(readyOffset > markerOffset, 'M2_RUNNER_FINAL_READINESS');
  assert.match(
    readinessOwner,
    /if \[\[ "\$\{ATTEMPT\}" -eq 60 \]\]; then\s+exit 1\s+fi\s+sleep 1/u,
    'M2_RUNNER_FINAL_READINESS',
  );
};

const runnerHeredoc = (runner, marker, code) => {
  const match = runner.match(new RegExp(`<<'${marker}'[^\\n]*\\n([\\s\\S]*?)\\n${marker}`, 'u'));
  assert.ok(match, code);
  return match[1];
};

const inspectGate3RunnerDenominators = (runner) => {
  const allIds = runnerHeredoc(runner, 'ASSERTION_INVENTORY', 'M2_RUNNER_ALL_ID_SET')
    .trim()
    .split('\n')
    .flatMap((line) => {
      const [row, suffixes, ...extra] = line.split('|');
      assert.deepEqual(extra, [], 'M2_RUNNER_ALL_ID_SET');
      return suffixes.split(/\s+/u).map((suffix) => `I06-G3-${row}-${suffix}`);
    });
  assert.equal(allIds.length, 170, 'M2_RUNNER_ALL_ID_SET');
  assert.equal(new Set(allIds).size, allIds.length, 'M2_RUNNER_ALL_ID_SET');
  assert.deepEqual(sorted(allIds), sorted(assertionIds()), 'M2_RUNNER_ALL_ID_SET');

  const sqlIds = runnerHeredoc(runner, 'SQL_ASSERTION_INVENTORY', 'M2_RUNNER_SQL_ID_SET')
    .trim()
    .split('\n');
  assert.equal(sqlIds.length, 29, 'M2_RUNNER_SQL_ID_SET');
  assert.equal(new Set(sqlIds).size, sqlIds.length, 'M2_RUNNER_SQL_ID_SET');
  assert.deepEqual(sorted(sqlIds), sorted(SQL_DATABASE_IDS), 'M2_RUNNER_SQL_ID_SET');

  for (const token of [
    'RUST_STORE_BINARY|138|PASS',
    'SQL_DATABASE|29|PASS',
    'MERGED|170|PASS',
    'store::tests::store_internal_outbox_json_cbor_proof_emits_exact_owned_ids',
    'ACTUAL_RUST_IDS',
    'ACTUAL_SQL_IDS',
    'ACTUAL_MERGED_IDS',
    '/usr/bin/diff -u "${EXPECTED_RUST_IDS}" "${ACTUAL_RUST_IDS}"',
    '/usr/bin/diff -u "${EXPECTED_SQL_IDS}" "${ACTUAL_SQL_IDS}"',
    '/usr/bin/diff -u "${EXPECTED_ALL_IDS}" "${ACTUAL_MERGED_IDS}"',
  ]) {
    assert.equal(runner.includes(token), true, `M2_RUNNER_DENOMINATOR_JOIN:${token}`);
  }
  assert.match(
    runner,
    /grep -Ec '\^I06_GATE3_ASSERTION\\\|RUST_STORE\\\|I06-G3-M14-I\(17-P-JSON-CBOR\|17-N-DECODE-JSON-CBOR\|18-N-JSON-CBOR\)\\\|PASS\$'[^\n]*\)" -eq 3 \]\]/u,
    'M2_RUNNER_DENOMINATOR_JOIN:STORE_INTERNAL_3',
  );
};

const inspectGate3RunnerSelector = (runner) => {
  const selector =
    "--test-name-pattern='M12-M15 runtime evidence closes the exact 170-ID bijection from complete runner logs'";
  assert.equal(runner.split(selector).length - 1, 1, 'M2_RUNNER_RUNTIME_SELECTOR');
  const selectorOffset = runner.indexOf(selector);
  const sqlLogOffset = runner.indexOf('| /usr/bin/tee "${SQL_PROOF_LOG}"');
  const mergedDiffOffset = runner.indexOf(
    '/usr/bin/diff -u "${EXPECTED_ALL_IDS}" "${ACTUAL_MERGED_IDS}"',
  );
  assert.ok(sqlLogOffset >= 0, 'M2_RUNNER_RUNTIME_SELECTOR');
  assert.ok(mergedDiffOffset > sqlLogOffset, 'M2_RUNNER_RUNTIME_SELECTOR');
  assert.ok(selectorOffset > mergedDiffOffset, 'M2_RUNNER_RUNTIME_SELECTOR');
};

const inspectGate3ProofInventories = (bundle) => {
  assert.equal(M12_M15_IDENTITY_OWNERSHIP_V1.length, 24, 'M2_PROOF_DENOMINATOR');
  const expected = assertionIds();
  const expectedSet = new Set(expected);
  assert.equal(expectedSet.size, 170, 'M2_PROOF_DENOMINATOR');
  assert.equal(
    expected.some((id) => id.includes('...')),
    false,
    'M2_PROOF_DENOMINATOR',
  );
  assert.equal(SQL_DATABASE_IDS.size, 29, 'M2_PROOF_DENOMINATOR');
  assert.equal(STORE_INTERNAL_IDS.size, 3, 'M2_PROOF_DENOMINATOR');
  const expectedRust = new Set(expected.filter((id) => !SQL_DATABASE_IDS.has(id)));
  const expectedRustBinary = new Set(
    expected.filter((id) => !SQL_DATABASE_IDS.has(id) && !STORE_INTERNAL_IDS.has(id)),
  );
  assert.equal(expectedRust.size, 141, 'M2_PROOF_DENOMINATOR');
  assert.equal(expectedRustBinary.size, 138, 'M2_PROOF_DENOMINATOR');

  const rustLiteralIds = new Set(
    [...bundle.rustProof.matchAll(/"(I06-G3-M\d{2}-I\d{2}-[A-Z0-9-]+)"/gu)].map(([, id]) => id),
  );
  assert.deepEqual(sorted(rustLiteralIds), sorted(expectedSet), 'M2_PROOF_DENOMINATOR');
  assert.deepEqual(
    sorted(
      [...rustLiteralIds].filter((id) => !SQL_DATABASE_IDS.has(id) && !STORE_INTERNAL_IDS.has(id)),
    ),
    sorted(expectedRustBinary),
    'M2_PROOF_DENOMINATOR',
  );
  assert.match(bundle.rustProof, /struct ProofRecorder/u, 'M2_PROOF_DENOMINATOR');
  assert.match(
    bundle.rustProof,
    /if !self\.passed\.insert\(assertion_id\)/u,
    'M2_PROOF_DENOMINATOR',
  );
  assert.match(bundle.rustProof, /actual != expected/u, 'M2_PROOF_DENOMINATOR');
  assert.match(
    bundle.rustProof,
    /I06_GATE3_ASSERTION_COUNT\|RUST_STORE_BINARY\|138\|PASS/u,
    'M2_PROOF_DENOMINATOR',
  );
  assert.doesNotMatch(
    bundle.rustProof,
    /for assertion_id in RUST_STORE_ASSERTION_IDS/u,
    'M2_PROOF_DENOMINATOR',
  );
  const storeIds = [
    ...bundle.store.matchAll(
      /I06_GATE3_ASSERTION\|RUST_STORE\|(I06-G3-M\d{2}-I\d{2}-[A-Z0-9-]+)\|PASS/gu,
    ),
  ].map(([, id]) => id);
  assert.deepEqual(sorted(storeIds), sorted(STORE_INTERNAL_IDS), 'M2_PROOF_DENOMINATOR');
  assert.match(
    bundle.store,
    /canonical_cbor\(&checkpoint_json\), checkpoint_cbor/u,
    'M2_PROOF_DENOMINATOR',
  );
  assert.match(
    bundle.store,
    /canonical_cbor\(&changed_checkpoint\), checkpoint_cbor/u,
    'M2_PROOF_DENOMINATOR',
  );
  assert.match(
    bundle.store,
    /canonical_cbor\(&changed_observed\), observed_cbor/u,
    'M2_PROOF_DENOMINATOR',
  );
};

const inspectM14CompleteIdentityOwnership = (bundle) => {
  const code = 'M2_COMPLETE_IDENTITY_OWNER';
  const candidateValidation = extractUniqueM2RustComponent(
    bundle.candidate,
    /fn validate\(&self\)[\s\S]*?\n {4}pub\(crate\) fn profile\(/gu,
    code,
  );
  for (const relation of [
    'validate_complete_durable_coverage(batch, self.authoritative_empty)?',
    'matches!(block.finality, CandidateBlockFinalityV1::Unfinalized { .. })',
    'validate_finality(profile, block)?',
    'validate_batch_local_uniqueness(&self.records)?',
    'validate_supplied_block_identity_uniqueness(&self.blocks)?',
  ]) {
    assert.equal(candidateValidation.includes(relation), true, `${code}:${relation}`);
  }
  const completeCoverage = extractUniqueM2RustComponent(
    bundle.candidate,
    /fn validate_complete_durable_coverage\([\s\S]*?\n\}\n\nfn validate_batch_local_uniqueness/gu,
    code,
  );
  for (const relation of [
    'authoritative_empty != batch.records.is_empty()',
    'batch.completed_watermark.block_number != batch.range.end',
    '!watermark_proven',
    '!batch.missing_intervals.is_empty()',
    '!batch.decode_failures.is_empty()',
  ]) {
    assert.equal(completeCoverage.includes(relation), true, `${code}:${relation}`);
  }
  const blockUniqueness = extractUniqueM2RustComponent(
    bundle.candidate,
    /fn validate_supplied_block_identity_uniqueness\([\s\S]*?\n\}\n\nfn validate_batch_local_uniqueness/gu,
    code,
  );
  for (const relation of [
    'decode_fixed_hex(&block.canonical_block_hash, 32)?',
    '!decoded_block_keys.insert((block.block_number, decoded_block_hash))',
    'CandidateStoreError::InvalidBinding',
  ]) {
    assert.equal(blockUniqueness.includes(relation), true, `${code}:${relation}`);
  }
  const uniqueness = extractUniqueM2RustComponent(
    bundle.candidate,
    /fn validate_batch_local_uniqueness\([\s\S]*?\n\}\n\nfn authoritative_profile_data_class/gu,
    code,
  );
  for (const owner of [
    'record_ids.insert(record.record_id.as_str())',
    'event_logs.insert((decode_fixed_hex(transaction_hash, 32)?, *log_index))',
    'state_calls.insert((',
    'record.block_number,',
    'decode_fixed_hex(&record.canonical_block_hash, 32)?',
    'decode_fixed_hex(target_address, 20)?',
    'decode_digest(call_parameter_digest)?',
    'receipts.insert(decode_fixed_hex(transaction_hash, 32)?)',
    'block_kinds.insert((',
    'material.identity.kind(),',
  ]) {
    assert.equal(uniqueness.includes(owner), true, `${code}:${owner}`);
  }
  for (const rawOwner of [
    'event_logs.insert((transaction_hash.as_str()',
    'record.canonical_block_hash.as_str()',
    'target_address.as_str()',
    'call_parameter_digest.as_str()',
    'receipts.insert(transaction_hash.as_str())',
  ]) {
    assert.equal(uniqueness.includes(rawOwner), false, `${code}:${rawOwner}`);
  }
  assert.equal(
    (
      bundle.migration0001.match(
        /UNIQUE \(projection_generation_id, transaction_hash, log_index\)/gu,
      ) ?? []
    ).length,
    1,
    `${code}:EVENT_LOG:0001_OWNER`,
  );
  assert.equal(
    (bundle.migration.match(/candidate_event_event_log_uq/gu) ?? []).length,
    0,
    `${code}:EVENT_LOG:NO_0003_DUPLICATE`,
  );
  const crossBatchOwner = extractUniqueM2RustComponent(
    bundle.rustProof,
    /async fn prove_cross_batch_database_identity_conflicts\([\s\S]*?\n\}(?=\n\n#\[derive\(Clone, Copy\)\]\nenum ProjectionIdentityMutation)/gu,
    code,
  );
  for (const [identity, constraint] of [
    ['RECORD_ID', 'candidate_event_record_id_uq'],
    ['EVENT_LOG', 'candidate_event_projection_generation_id_transaction_hash_l_key'],
    ['STATE_CALL', 'candidate_event_state_call_uq'],
    ['TRANSACTION_RECEIPT', 'candidate_event_receipt_uq'],
    ['BLOCK_KIND', 'candidate_event_block_kind_uq'],
  ]) {
    assert.equal(
      crossBatchOwner.includes(`"${identity}",\n            "${constraint}"`),
      true,
      `${code}:${identity}:RUNTIME_OWNER`,
    );
  }
  assert.equal(
    crossBatchOwner.includes('candidate_event_event_log_uq'),
    false,
    `${code}:EVENT_LOG:STALE_RUNTIME_OWNER`,
  );
  for (const index of [
    'candidate_event_record_id_uq',
    'candidate_event_state_call_uq',
    'candidate_event_receipt_uq',
    'candidate_event_block_kind_uq',
  ]) {
    assert.equal(
      (bundle.migration.match(new RegExp(`CREATE UNIQUE INDEX ${index}\\b`, 'gu')) ?? []).length,
      1,
      `${code}:${index}`,
    );
    assert.equal(
      (crossBatchOwner.match(new RegExp(`"${index}"`, 'gu')) ?? []).length,
      1,
      `${code}:${index}:runtime`,
    );
  }
  for (const fixtureRelation of [
    'let first_record_block = range_end.checked_sub(2)',
    'block_number: range_end,',
    'decode_failures: vec![],',
    'block_number: range_end,\n            canonical_block_hash: final_block_hash,',
    'fn partial_decode_batch(',
    'I06_GATE3_DURABLE_INCOMPLETE_BATCH_ACCEPTED',
    'I06_GATE3_CROSS_BATCH_IDENTITY_RESULT_MISMATCH',
    'error.code().as_deref() == Some("23505")',
    'before != after',
  ]) {
    assert.equal(bundle.rustProof.includes(fixtureRelation), true, `${code}:${fixtureRelation}`);
  }
  assert.match(
    bundle.store,
    /payload_json->>'batchId'='batch-1'[\s\S]*?assert!\(failures\.is_empty\(\)\)[\s\S]*?CandidateDecodeFailureV1[\s\S]*?canonical_cbor\(&changed_checkpoint\), checkpoint_cbor/u,
    code,
  );
  assert.equal(
    (bundle.sqlProof.match(/payload_json->'decodeFailures'='\[\]'::jsonb/gu) ?? []).length,
    2,
    code,
  );
  assert.equal(
    (bundle.sqlProof.match(/payload_json->'missingIntervals'='\[\]'::jsonb/gu) ?? []).length,
    2,
    code,
  );
  assert.match(bundle.sqlProof, /affected_start=8 AND affected_end=20/u, code);
  for (const relation of [
    'let observed_head_rows = sqlx::query(',
    'SELECT max(latest.batch_sequence)',
    'if observed_head_rows.len() != 1',
    'let observed_head_sequence = parse_u64(&observed_head.try_get::<String, _>(0)?)?',
    'let affected_end = parse_u64(&observed_head.try_get::<String, _>(2)?)?',
    'observed_head_state != "COMPLETE" || invalidation.affected_end != affected_end',
    'locked_head_matches != 1',
    '.bind(affected_end.to_string())',
    'validate_affected_event_ids(&event_ids)?',
    'prove_authoritative_empty_invalidation',
    'I06-G3-M15-I22-N-EMPTY',
  ]) {
    assert.ok(
      bundle.store.includes(relation) || bundle.rustProof.includes(relation),
      `${code}:REORG_TAIL_OR_EMPTY:${relation}`,
    );
  }

  for (const relation of [
    'fn parse_strict_json(bytes: &[u8], max_depth: u32)',
    'duplicate JSON object member',
    'let value = parse_strict_json(bytes, max_json_depth)?;',
    'eth_sendRawTransaction',
    '"blockNumber":"0xf","blockNumber":"0x10"',
  ]) {
    assert.ok(bundle.multiRpcNormalization.includes(relation), `${code}:STRICT_JSON:${relation}`);
  }
  assert.equal(
    (
      bundle.multiRpcNormalization.match(
        /let value = parse_strict_json\(bytes, max_json_depth\)\?;/gu,
      ) ?? []
    ).length,
    5,
    `${code}:STRICT_JSON_REQUEST_AND_RESPONSE`,
  );
};

const inspectPostReviewCandidateAuthority = (bundle) => {
  const code = 'M2_POST_REVIEW_CANDIDATE_AUTHORITY';
  const providerWrapper = extractUniqueM2RustComponent(
    bundle.indexerValidation,
    /pub fn validate_candidate_projection_batch_with_predecessor\([\s\S]*?\n\}/gu,
    code,
  );
  assert.match(
    providerWrapper,
    /validate_candidate_projection_batch_structure\(profile, plan, batch\)\?;\s*validate_candidate_records\(&batch\.records, true\)\?;\s*validate_predecessor\(batch, predecessor\)/u,
    code,
  );
  const structureOwner = extractUniqueM2RustComponent(
    bundle.indexerValidation,
    /pub fn validate_candidate_projection_batch_structure\([\s\S]*?\n\}(?=\n\nfn is_exact_raw_sha256)/gu,
    code,
  );
  assert.match(structureOwner, /batch\.predecessor_batch_digest == "GENESIS"/u, code);
  assert.doesNotMatch(structureOwner, /prior\.batch_sequence|prior\.range\.end/u, code);

  const materialOwner = extractUniqueM2RustComponent(
    bundle.candidate,
    /pub struct CandidateBatchMaterialV1 \{[\s\S]*?\n\}/gu,
    code,
  );
  assert.doesNotMatch(materialOwner, /predecessor:/u, code);
  assert.match(bundle.candidate, /let \(profile, plan, batch, binding\) = context;/u, code);
  assert.doesNotMatch(bundle.candidate, /_predecessor|Option<\(&CandidateProjectionBatchV1/u, code);
  assert.match(
    bundle.candidate,
    /validate_candidate_projection_batch_structure\(profile, plan, batch\)/u,
    code,
  );

  const persistOwner = extractUniqueM2RustComponent(
    bundle.store,
    /pub async fn persist_batch\([\s\S]*?\n {4}\}(?=\n\n {4}pub async fn invalidate_reorg)/gu,
    code,
  );
  for (const relation of [
    'lock_generation_root(&mut transaction, binding).await?',
    'read_partition_checkpoint_state_after_generation_lock(',
    'prior.state == "COMPLETE"',
    'predecessor_digest(batch)?.as_deref() == Some(prior.batch_digest.as_slice())',
    'prior.range_end.checked_add(1) == Some(batch.range.start)',
    '"DATA-6044-FBC-011-PC-RUNTIME-3009"',
    'PersistenceOutcome::QuarantinedPredecessorMismatch',
    'lock_outbox_head(',
  ]) {
    assert.ok(persistOwner.includes(relation), `${code}:${relation}`);
  }
  const persistOrder = [
    'lock_generation_root(',
    'registered_partition(',
    'read_partition_checkpoint_state_after_generation_lock(',
    'for block in material.blocks()',
    'for record_material in material.records()',
    'INSERT INTO candidate.checkpoint(',
    'lock_outbox_head(',
  ].map((relation) => persistOwner.indexOf(relation));
  assert.ok(
    persistOrder.every(
      (offset, index) => offset >= 0 && (index === 0 || offset > persistOrder[index - 1]),
    ),
    `${code}:APPEND_LOCK_ORDER`,
  );
  assert.doesNotMatch(
    persistOwner,
    /lock_existing_append_children|FROM candidate\.candidate_(?:block|event)[\s\S]*?FOR UPDATE/u,
    `${code}:APPEND_CHILD_SCAN`,
  );
  assert.match(
    bundle.rustProof,
    /wrong_predecessor_batch[\s\S]*?I06-G3-M14-I16-N-PREDECESSOR[\s\S]*?QuarantinedPredecessorMismatch/u,
    code,
  );
  assert.match(
    bundle.rustProof,
    /before_predecessor\.partition != after_predecessor\.partition[\s\S]*?before_predecessor\.invalidation != after_predecessor\.invalidation[\s\S]*?before_predecessor\.quarantine == after_predecessor\.quarantine/u,
    code,
  );

  const reorgType = extractUniqueM2RustComponent(
    bundle.store,
    /pub struct ReorgInvalidation \{[\s\S]*?\n\}/gu,
    code,
  );
  assert.doesNotMatch(reorgType, /pub (?:binding|new_anchor|evidence_digest)|Serialize/u, code);
  const reorgConstructor = extractUniqueM2RustComponent(
    bundle.store,
    /impl ReorgInvalidation \{[\s\S]*?\n\}(?=\n\n#\[derive\(Clone, Copy)/gu,
    code,
  );
  for (const relation of [
    'observation: (&ReadExecutionResult, &CandidateBatchMaterialV1)',
    'RouteExecutionV1::IdempotentRead',
    'RouteOutcomeV1::Selected(selected)',
    'selected.truth() == ResolutionTruth::Success',
    'selected.agreement_attempt_ids().is_empty()',
    'attempt.envelope().identity().anchor != *request_anchor',
    'selected_normalized_bytes(agreement_id.as_str())',
    'selected_normalized_digest(agreement_id.as_str())',
    'selected_provider_observed_anchor(agreement_id.as_str())',
    'digest_hex(normalized_bytes) != selected_digest',
    'resolution.observed_anchor() != observed_anchor',
    'provider_observed_anchor = Some(observed_anchor.clone())',
    'provider_normalized_bytes = Some(normalized_bytes)',
    'value.anchor == provider_observed_anchor',
    'new_anchor: provider_observed_anchor',
    'evidence_digest: digest_hex(&canonical_cbor(&evidence_value))',
  ]) {
    assert.ok(reorgConstructor.includes(relation), `${code}:${relation}`);
  }
  assert.doesNotMatch(reorgConstructor, /new_anchor:\s*request_anchor\.clone/u, code);
  assert.doesNotMatch(reorgConstructor, /new_anchor:\s*observation\.anchor/u, code);
  assert.doesNotMatch(reorgConstructor, /RequestRouteWitnessV1/u, code);
  assert.doesNotMatch(
    reorgConstructor,
    /witness\s*\.attempts\(\)\s*\.iter\(\)\s*\.any\(\|attempt\| attempt\.resolution\(\)\.is_none\(\)\)/u,
    code,
  );
  const reorgValidationOwner = extractUniqueM2RustComponent(
    bundle.store,
    /fn validate_reorg\([\s\S]*?\n\}(?=\n\nfn decode_anchor_identity)/gu,
    code,
  );
  for (const relation of [
    'decode_anchor_identity(&value.old_anchor)?',
    'decode_anchor_identity(&value.new_anchor)?',
    'old_genesis_hash != new_genesis_hash',
    'old_block_hash == new_block_hash',
  ]) {
    assert.ok(reorgValidationOwner.includes(relation), `${code}:REORG_IDENTITY:${relation}`);
  }
  assert.doesNotMatch(
    reorgValidationOwner,
    /old_anchor\.block_hash\s*==\s*value\.new_anchor\.block_hash/u,
    code,
  );
  const decodedAnchorIdentityOwner = extractUniqueM2RustComponent(
    bundle.store,
    /fn decode_anchor_identity\([\s\S]*?\n\}(?=\n\nfn anchor_matches_profile)/gu,
    code,
  );
  assert.match(
    decodedAnchorIdentityOwner,
    /decode_fixed_hex\(&anchor\.genesis_hash, 32\)\?/u,
    `${code}:REORG_EXACT_32_BYTE_GENESIS`,
  );
  assert.match(
    decodedAnchorIdentityOwner,
    /decode_fixed_hex\(\s*anchor\s*\.block_hash\s*\.as_deref\(\)\s*\.ok_or\(CandidateStoreError::InvalidBinding\)\?,\s*32,?\s*\)\?/u,
    `${code}:REORG_EXACT_32_BYTE_BLOCK`,
  );
  const anchorProfileOwner = extractUniqueM2RustComponent(
    bundle.store,
    /fn anchor_matches_profile\([\s\S]*?\n\}(?=\n\nasync fn set_context)/gu,
    code,
  );
  assert.match(
    anchorProfileOwner,
    /decode_anchor_identity\(anchor\)\?[\s\S]*?decode_fixed_hex\(&profile\.genesis_hash, 32\)\?/u,
    code,
  );
  const anchorPayloadOwner = extractUniqueM2RustComponent(
    bundle.store,
    /fn anchor_payload\([\s\S]*?\n\}(?=\n\nfn projection_profile_scalars_match)/gu,
    code,
  );
  assert.match(
    anchorPayloadOwner,
    /decode_anchor_identity\(anchor\)\?[\s\S]*?format!\("0x\{\}", hex_bytes\(&genesis_hash\)\)[\s\S]*?format!\("0x\{\}", hex_bytes\(&block_hash\)\)/u,
    code,
  );

  const normalizedType = extractUniqueM2RustComponent(
    bundle.multiRpcNormalization,
    /pub struct LocalNormalizedResponseV1 \{[\s\S]*?\n\}/gu,
    code,
  );
  assert.match(normalizedType, /provider_observed_anchor: Option<ChainReadAnchorV1>/u, code);
  const decodedAnchorOwner = extractUniqueM2RustComponent(
    bundle.multiRpcNormalization,
    /fn provider_observed_anchor\([\s\S]*?\n\}(?=\n\nfn encode_lower_hex)/gu,
    code,
  );
  for (const relation of [
    'record.block_number != first.block_number || record.block_hash != first.block_hash',
    'block_number: Some(first.block_number)',
    'block_hash: Some(format!("0x{}", encode_lower_hex(&first.block_hash)))',
    'if &observed != request_anchor',
  ]) {
    assert.ok(decodedAnchorOwner.includes(relation), `${code}:NORMALIZED_ANCHOR:${relation}`);
  }
  const liveDraftOwner = extractUniqueM2RustComponent(
    bundle.multiRpcRuntime,
    /fn to_draft\([\s\S]*?\n {4}\}(?=\n\})/gu,
    code,
  );
  assert.match(
    liveDraftOwner,
    /\(Some\(normalized\), ResolutionTruth::Success\)[\s\S]*?provider_observed_anchor\(\)[\s\S]*?observed_anchor,/u,
    code,
  );
  assert.doesNotMatch(
    liveDraftOwner,
    /ResolutionTruth::Success\)[\s\S]*?observed_anchor:\s*request\.anchor\.clone\(\)/u,
    code,
  );
  assert.match(
    bundle.multiRpcRuntime,
    /provider_observed_anchor_is_derived_from_decoded_result_before_terminal_witness/u,
    code,
  );
  const runtimeResult = extractUniqueM2RustComponent(
    bundle.multiRpcRuntime,
    /pub struct ReadExecutionResult \{[\s\S]*?\n\}/gu,
    code,
  );
  assert.match(
    runtimeResult,
    /selected_responses: BTreeMap<String, SelectedProviderResponseV1>/u,
    code,
  );
  assert.doesNotMatch(runtimeResult, /pub selected_responses/u, code);
  assert.match(
    bundle.multiRpcRuntime,
    /fn retain_selected_responses\([\s\S]*?normalized\.digest\(\) != selected\.selected_result_digest\(\)\.as_str\(\)[\s\S]*?canonical\.is_some_and\(\|value\|[\s\S]*?value\.bytes\(\) != normalized\.bytes\(\)[\s\S]*?value\.provider_observed_anchor\(\) != normalized\.provider_observed_anchor\(\)/u,
    code,
  );
  assert.match(bundle.indexerCargo, /openpc-multi-rpc = \{ path = "\.\.\/multi-rpc" \}/u, code);
  assert.match(
    bundle.rustProof,
    /LocalFixtureRouteExecutorV1::for_i06_eth_get_logs\([\s\S]*?\.execute\(\)/u,
    code,
  );
  assert.doesNotMatch(bundle.rustProof, /fn qualified_reorg_witness/u, code);
  for (const counterexample of [
    'I06_GATE3_REORG_REQUEST_DECODED_ANCHOR_MISMATCH_ADMITTED',
    'SELECTED_DIGEST_SUBSTITUTION',
    'UNANCHORED_AUTHORIZED_EMPTY_RESULT',
    'CROSS_BINDING_OBSERVATION',
    'I06_GATE3_REORG_GENESIS_HASH_CLASS_ADMITTED',
    'I06_GATE3_REORG_BLOCK_HASH_CLASS_ADMITTED',
    'I06_GATE3_REORG_SAME_ANCHOR_ADMITTED',
    'format!("0x{same_block_hash}")',
  ]) {
    assert.ok(bundle.rustProof.includes(counterexample), `${code}:${counterexample}`);
  }
  const reorgConstructorTest = extractUniqueM2RustComponent(
    bundle.rustProof,
    /async fn reorg_invalidation_derives_anchor_from_selected_provider_observation\(\)[\s\S]*?\n {4}\}(?=\n\})/gu,
    code,
  );
  for (const relation of [
    'raw-versus-prefixed-same-block',
    'missing-old-block',
    'malformed-old-block',
    'malformed-old-genesis',
    'different-old-genesis',
    'missing-provider-block',
    'malformed_provider_block',
    'malformed_provider_genesis',
  ]) {
    assert.ok(
      reorgConstructorTest.includes(relation),
      `${code}:OPAQUE_CONSTRUCTOR_REORG_ANCHOR_CLASS:${relation}`,
    );
  }
  assert.match(
    bundle.store,
    /fn reorg_anchor_validation_uses_decoded_hash_identity_and_canonical_wire_hex\(\)[\s\S]*?anchor_payload\(valid\.new_anchor\(\)\)[\s\S]*?format!\("0x\{genesis\}"\)[\s\S]*?format!\("0x\{new_hash\}"\)/u,
    `${code}:PRIVATE_OWNER_CANONICAL_WIRE_CLASS`,
  );
  assert.match(
    bundle.rustProof,
    /unanchored_batch\.observations\.clear\(\);[\s\S]*?require_fixture_invalid_batch\([\s\S]*?"M15-unanchored-observation-constructor-negative"/u,
    `${code}:UNANCHORED_OBSERVATION_CONSTRUCTOR_OWNER`,
  );
  assert.match(
    bundle.rustProof,
    /fn require_fixture_invalid_batch\([\s\S]*?Err\(CandidateStoreError::InvalidBatch\) => Ok\(\(\)\)[\s\S]*?I06_GATE3_FIXTURE_REJECTION_MISMATCH/u,
    `${code}:UNANCHORED_OBSERVATION_EXACT_RESULT`,
  );
  const reorgOwner = extractUniqueM2RustComponent(
    bundle.store,
    /pub async fn invalidate_reorg\([\s\S]*?\n {4}\}(?=\n\n {4}pub async fn close)/gu,
    code,
  );
  const reorgOrder = [
    'lock_generation_root(',
    'FROM candidate.candidate_partition cp',
    'let observed_head_rows = sqlx::query',
    'let block_rows = sqlx::query',
    'let event_rows = sqlx::query',
    'let checkpoint_rows = sqlx::query',
    'locked_head_matches != 1',
    'lock_outbox_head(',
  ].map((relation) => reorgOwner.indexOf(relation));
  assert.ok(
    reorgOrder.every(
      (offset, index) => offset >= 0 && (index === 0 || offset > reorgOrder[index - 1]),
    ),
    `${code}:REORG_LOCK_ORDER`,
  );
  for (const relation of [
    "g.state IN ('READY','ACTIVE') AND pp.state='QUALIFIED' AND sp.state='QUALIFIED'",
    'ORDER BY candidate_block_id FOR UPDATE',
    'ORDER BY candidate_event_id FOR UPDATE',
    'ORDER BY checkpoint_kind,batch_sequence,checkpoint_id FOR UPDATE',
    'anchor_matches_profile(&invalidation.old_anchor, &profile)',
    'anchor_matches_profile(&invalidation.new_anchor, &profile)',
    '!qualified_observation',
  ]) {
    assert.ok(reorgOwner.includes(relation), `${code}:${relation}`);
  }
  const reorgCheckpointLock = extractUniqueM2RustComponent(
    reorgOwner,
    /let checkpoint_rows = sqlx::query\([\s\S]*?\.fetch_all\(&mut \*transaction\)\s*\.await\?;/gu,
    code,
  );
  for (const relation of [
    'FROM candidate.checkpoint c',
    "c.state='COMPLETE' AND c.range_start <= $6::numeric AND c.range_end >= $5::numeric",
    'ORDER BY checkpoint_kind,batch_sequence,checkpoint_id FOR UPDATE',
    '.bind(invalidation.affected_start.to_string())',
    '.bind(affected_end.to_string())',
  ]) {
    assert.ok(reorgCheckpointLock.includes(relation), `${code}:REORG_CHECKPOINT_LOCK:${relation}`);
  }
  assert.doesNotMatch(
    reorgCheckpointLock,
    /candidate_partition_id=\$4\s*ORDER BY checkpoint_kind/u,
    `${code}:REORG_UNBOUNDED_CHECKPOINT_SCAN`,
  );
  const durableHeadOwner = extractUniqueM2RustComponent(
    reorgOwner,
    /let observed_head_rows = sqlx::query\([\s\S]*?let affected_end = parse_u64\([\s\S]*?\);/gu,
    code,
  );
  for (const relation of [
    'SELECT batch_sequence::text,state::text,range_end::text',
    'SELECT max(latest.batch_sequence) FROM candidate.checkpoint latest',
    'latest.participant_id=$1 AND latest.privacy_domain_id=$2',
    'latest.projection_generation_id=$3 AND latest.candidate_partition_id=$4',
    'if observed_head_rows.len() != 1',
    'observed_head_state != "COMPLETE" || invalidation.affected_end != affected_end',
  ]) {
    assert.ok(durableHeadOwner.includes(relation), `${code}:DURABLE_REORG_HEAD:${relation}`);
  }
  assert.doesNotMatch(durableHeadOwner, /FOR UPDATE/u, `${code}:EARLY_CHECKPOINT_LOCK`);
  assert.match(
    reorgOwner,
    /let checkpoint_rows = sqlx::query\([\s\S]*?let mut locked_head_matches = 0_u8;[\s\S]*?batch_sequence == observed_head_sequence[\s\S]*?locked_head_matches != 1[\s\S]*?lock_outbox_head\(/u,
    `${code}:LOCKED_HEAD_REVALIDATION`,
  );

  assert.doesNotMatch(
    bundle.migration,
    /candidate\.(?:register_partition|lock_partition)\s*\(/u,
    code,
  );
  assert.doesNotMatch(bundle.migration, /SECURITY\s+DEFINER/iu, code);
  const registerOwner = extractUniqueM2RustComponent(
    bundle.store,
    /pub async fn register_partition\([\s\S]*?\n {4}\}(?=\n\n {4}pub async fn persist_batch)/gu,
    code,
  );
  assert.doesNotMatch(registerOwner, /INSERT INTO candidate\.candidate_partition/u, code);
  assert.match(registerOwner, /lock_generation_root[\s\S]*?registered_partition/u, code);
  const provisionOwner = extractUniqueM2RustComponent(
    bundle.rustProof,
    /async fn provision_candidate_partitions\([\s\S]*?\n\}(?=\n\nfn owner_database_url)/gu,
    code,
  );
  for (const relation of [
    'SET LOCAL ROLE openpc_candidate_index_owner',
    'INSERT INTO candidate.candidate_partition(',
    'OPENPC_I06_GATE3_OWNER_DATABASE_URL',
  ]) {
    const owner = relation.startsWith('OPENPC_') ? bundle.rustProof : provisionOwner;
    assert.ok(owner.includes(relation), `${code}:${relation}`);
  }
  assert.match(
    bundle.runner,
    /OPENPC_I06_GATE3_OWNER_DATABASE_URL="\$\{OWNER_DATABASE_URL\}"/u,
    code,
  );
  assert.match(bundle.runner, /SECURITY_DEFINER_OR_RUNTIME_PARTITION_FUNCTION_PRESENT/u, code);
  assert.match(bundle.runner, /I06_GATE3_RUNTIME_FUNCTION_OWNERSHIP_INVALID/u, code);
};

const inspectM2CompleteProofDataflow = (bundle) => {
  const code = 'M2_COMPLETE_PROOF_DATAFLOW';
  const generation = '018f47a5-4a58-7b21-8f3a-555555555555';
  const fullPrimaryIdentity = [
    "participant_id='018f47a5-4a58-7b21-8f3a-111111111111'",
    "privacy_domain_id='018f47a5-4a58-7b21-8f3a-222222222222'",
    `projection_generation_id='${generation}'`,
    "source_profile_id='018f47a5-4a58-7b21-8f3a-333333333333'",
    "source_id='source'",
    "partition_id='partition'",
  ].join(' AND ');

  const predecessorOwner = extractUniqueM2SqlComponent(
    bundle.runner,
    /DO\s+\$gate3\$[\s\S]*?\$gate3\$\s*;/giu,
    code,
  );
  assert.ok(
    predecessorOwner.includes(
      `SELECT candidate_partition_id INTO STRICT candidate_partition_uuid FROM candidate.candidate_partition WHERE ${fullPrimaryIdentity};`,
    ),
    code,
  );
  assert.doesNotMatch(
    predecessorOwner,
    /SELECT candidate_partition_id FROM candidate\.candidate_partition WHERE source_id='source' AND partition_id='partition'/u,
    code,
  );

  assert.doesNotMatch(bundle.rustProof, /\bLIMIT\s+1\b/iu, code);
  assert.equal((bundle.store.match(/\bLIMIT\s+1\b/giu) ?? []).length, 0, code);
  assert.match(
    bundle.store,
    /ORDER BY checkpoint_kind,batch_sequence,checkpoint_id FOR UPDATE/u,
    code,
  );
  const cardinalityOwner = extractUniqueM2RustComponent(
    bundle.rustProof,
    /fn take_exactly_one\([\s\S]*?\n\}(?=\n\nasync fn retained_identity_is_exact\()/gu,
    code,
  );
  assert.match(cardinalityOwner, /rows\.len\(\) != 1/u, code);
  assert.match(cardinalityOwner, /I06_GATE3_DATABASE_CARDINALITY_MISMATCH/u, code);

  const retainedOwner = extractUniqueM2RustComponent(
    bundle.rustProof,
    /async fn retained_identity_is_exact\([\s\S]*?\n\}(?=\n\nasync fn prove_committed_store_outputs\()/gu,
    code,
  );
  for (const relation of [
    'JOIN candidate.candidate_partition cp ON cp.candidate_partition_id=ce.candidate_partition_id',
    'cp.participant_id=$1',
    'cp.privacy_domain_id=$2',
    'cp.projection_generation_id=$3',
    'cp.source_profile_id=$4',
    'cp.source_id=$5',
    'cp.partition_id=$6',
    'ce.projection_generation_id=$3',
    'ce.record_kind=$7',
    'ce.record_id=$8',
    'take_exactly_one(rows, &format!("retained-identity-{data_class}"))?',
  ]) {
    assert.ok(retainedOwner.includes(relation), `${code}:retained:${relation}`);
  }

  const committedOwner = extractUniqueM2RustComponent(
    bundle.rustProof,
    /async fn prove_committed_store_outputs\([\s\S]*?\n\}(?=\n\nfn uuid_is_v7\()/gu,
    code,
  );
  for (const relation of [
    'WHERE participant_id=$1 AND privacy_domain_id=$2 AND projection_generation_id=$3 AND source_profile_id=$4 AND source_id=$5 AND partition_id=$6',
    'take_exactly_one(partition_rows, "primary-candidate-partition")?',
    'FROM candidate.candidate_block WHERE projection_generation_id=$1 AND candidate_partition_id=$2',
    'WHERE projection_generation_id=$1 AND candidate_partition_id=$2',
    'FROM candidate.checkpoint WHERE projection_generation_id=$1 AND candidate_partition_id=$2',
    'blocks.len() == 3',
    'events.len() == nonempty_batch.records.len()',
    'checkpoints.len() == 2',
  ]) {
    assert.ok(committedOwner.includes(relation), `${code}:committed:${relation}`);
  }

  const crossBatchOwner = extractUniqueM2RustComponent(
    bundle.rustProof,
    /async fn prove_cross_batch_database_identity_conflicts\([\s\S]*?\n\}(?=\n\n#\[derive\(Clone, Copy\)\]\nenum ProjectionIdentityMutation)/gu,
    code,
  );
  assert.equal(
    (crossBatchOwner.match(/JOIN candidate\.candidate_partition cp/gu) ?? []).length,
    5,
    code,
  );
  assert.equal((crossBatchOwner.match(/cp\.participant_id=\$1/gu) ?? []).length, 5, code);
  assert.equal(
    (crossBatchOwner.match(/ce\.record_kind=\$7 AND ce\.record_id=\$8/gu) ?? []).length,
    5,
    code,
  );
  for (const constraint of [
    'candidate_event_record_id_uq',
    'candidate_event_projection_generation_id_transaction_hash_l_key',
    'candidate_event_state_call_uq',
    'candidate_event_receipt_uq',
    'candidate_event_block_kind_uq',
  ]) {
    assert.ok(crossBatchOwner.includes(constraint), `${code}:constraint:${constraint}`);
  }

  const invalidationOwner = extractUniqueM2RustComponent(
    bundle.rustProof,
    /async fn prove_invalidation_outputs\([\s\S]*?\n\}(?=\n\nasync fn seed_exact_preexisting_contract\()/gu,
    code,
  );
  for (const relation of [
    'JOIN candidate.candidate_partition cp ON cp.candidate_partition_id=ci.candidate_partition_id',
    'cp.participant_id=$1',
    'cp.privacy_domain_id=$2',
    'cp.projection_generation_id=$3',
    'cp.source_profile_id=$4',
    'cp.source_id=$5',
    'cp.partition_id=$6',
    'ci.affected_start=$7::numeric',
    'ci.affected_end=$8::numeric',
    "ci.evidence_digest=decode($9,'hex')",
    'take_exactly_one(invalidation_rows, "primary-candidate-invalidation")?',
    "cp.source_id=$5 AND cp.partition_id=$6 AND ce.projection_generation_id=$3 AND ce.record_kind='EVENT_LOG' AND ce.record_id=$7",
    'take_exactly_one(other_partition_rows, "other-partition-candidate-event")?',
    'JOIN candidate.candidate_block cb ON cb.candidate_block_id=ce.candidate_block_id AND cb.projection_generation_id=$1 AND cb.candidate_partition_id=$2',
    "WHERE aggregate_type='candidate-partition' AND aggregate_id=$1 AND aggregate_sequence=5 AND event_type='io.openpc.indexer.projection.candidate.invalidated.v1' AND payload_json->>'invalidationId'=$2",
    '.bind(&invalidation_id)',
    "WHERE aggregate_type='candidate-partition' AND aggregate_id=$1 AND event_type<>'io.openpc.indexer.projection.candidate.invalidated.v1'",
    "WHERE projection_generation_id=$1 AND candidate_partition_id=$2 AND state <> 'REMOVED' AND observed_at <= $3::timestamptz",
  ]) {
    assert.ok(invalidationOwner.includes(relation), `${code}:invalidation:${relation}`);
  }

  const storeInternalOwner = extractUniqueM2RustComponent(
    bundle.store,
    /async fn store_internal_outbox_json_cbor_proof_emits_exact_owned_ids\(\)[\s\S]*?\n {4}\}(?=\n\})/gu,
    code,
  );
  for (const relation of [
    'WHERE participant_id=$1 AND privacy_domain_id=$2 AND projection_generation_id=$3 AND source_profile_id=$4 AND source_id=$5 AND partition_id=$6',
    'take_exactly_one_proof_row(partition_rows, "primary candidate partition")',
    "aggregate_type='candidate-partition' AND aggregate_id=$1 AND event_type=$2 AND aggregate_sequence=3 AND payload_json->>'batchId'='batch-1'",
    'take_exactly_one_proof_row(checkpoint_rows, "batch-1 checkpoint outbox")',
    "projection_generation_id=$1 AND candidate_partition_id=$2 AND record_kind='EVENT_LOG' AND record_id='record-1-1'",
    'take_exactly_one_proof_row(candidate_rows, "primary EVENT_LOG candidate")',
    "aggregate_type='candidate-partition' AND aggregate_id=$1 AND event_type=$2 AND aggregate_sequence=1 AND payload_json->>'candidateId'=$3",
    'take_exactly_one_proof_row(observed_rows, "record-1-1 observed outbox")',
    'CandidateDecodeFailureV1',
    'canonical_cbor(&changed_checkpoint)',
  ]) {
    assert.ok(storeInternalOwner.includes(relation), `${code}:store-internal:${relation}`);
  }

  const sql = bundle.sqlProof.replace(/\/\*[\s\S]*?\*\//gu, ' ').replace(/--[^\r\n]*/gu, ' ');
  const prerequisiteHelper = extractUniqueM2SqlComponent(
    sql,
    /CREATE\s+FUNCTION\s+pg_temp\.i06_require_exact_rejection\([\s\S]*?\$\$\s*;/giu,
    code,
  );
  for (const diagnostic of [
    'GET STACKED DIAGNOSTICS actual_sqlstate = RETURNED_SQLSTATE, actual_message = MESSAGE_TEXT, actual_detail = PG_EXCEPTION_DETAIL',
    'actual_sqlstate IS DISTINCT FROM p_expected_sqlstate',
    'actual_message IS DISTINCT FROM p_expected_message',
    "NULLIF(actual_detail,'') IS DISTINCT FROM NULLIF(p_expected_detail,'')",
    'I06_GATE3_PREREQUISITE_RESULT_MISMATCH|',
  ]) {
    assert.ok(prerequisiteHelper.includes(diagnostic), `${code}:diagnostic:${diagnostic}`);
  }
  const negativeOwner = extractUniqueM2SqlComponent(
    sql,
    /DO\s+\$negative\$[\s\S]*?\$negative\$\s*;/giu,
    code,
  );
  assert.equal(
    (negativeOwner.match(/pg_temp\.i06_require_exact_rejection\(/gu) ?? []).length,
    10,
    code,
  );
  assert.doesNotMatch(negativeOwner, /rejected\s*:=\s*true|EXCEPTION\s+WHEN\s+OTHERS/iu, code);
  assert.doesNotMatch(negativeOwner, /gen_random_uuid\s*\(/iu, code);
  for (const mutationUuid of [
    '018f47a5-4a58-7b21-8f3a-d10000000001',
    '018f47a5-4a58-7b21-8f3a-d20000000001',
    '018f47a5-4a58-7b21-8f3a-d20000000002',
    '018f47a5-4a58-7b21-8f3a-d30000000001',
  ]) {
    assert.equal(
      (negativeOwner.match(new RegExp(mutationUuid, 'gu')) ?? []).length,
      1,
      `${code}:uuid-v7:${mutationUuid}`,
    );
  }
  for (const exactOwner of [
    'block_number=8',
    "record_kind=''EVENT_LOG'' AND record_id=''record-1-1''",
    "batch_id=''batch-2'' AND batch_sequence=2",
    "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.candidate_block'",
    "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.candidate_event'",
    "'P0001','DATA-6206-CHECKPOINT-TRANSITION-INVALID',''",
    "'42501','permission denied for table projection_profile',''",
    "'candidate.source_profile.qualified-referent-runtime-mutation'",
    "'42501','permission denied for table source_profile',''",
    'I06_GATE3_SOURCE_PROFILE_RUNTIME_MUTATION_EFFECT',
    "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.outbox_event'",
    "'42501','permission denied for table candidate_invalidation',''",
    "'candidate.candidate_event.removed_at'",
    "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.candidate_event.removed_at'",
    "subject=''urn:openpc:candidate-partition:018f47a5-4a58-7b21-8f3a-d40000000001''::openpc.openpc_urn",
  ]) {
    assert.ok(negativeOwner.includes(exactOwner), `${code}:negative:${exactOwner}`);
  }
  assert.equal((negativeOwner.match(/removed_at=clock_timestamp\(\)/gu) ?? []).length, 1, code);
  assert.doesNotMatch(
    negativeOwner,
    /'observed_at=observed_at\+interval ''1 second''','removed_at=clock_timestamp\(\)'/u,
    code,
  );
  const checkpointEventsOwner = extractUniqueM2SqlIfOwner(
    sql,
    'I06_GATE3_CHECKPOINT_EVENTS_EXACT',
    code,
  );
  assert.match(
    checkpointEventsOwner,
    /aggregate_sequence=4[\s\S]*?payload_json->>'batchId'='batch-2'[\s\S]*?payload_json->'decodeFailures'='\[\]'::jsonb[\s\S]*?payload_json->'missingIntervals'='\[\]'::jsonb[\s\S]*?payload_json->>'predecessorBatchDigest' IS NOT NULL AND payload_json->>'authority'='CANDIDATE_ONLY'/u,
    code,
  );
  assert.ok(
    negativeOwner.includes("'42501','permission denied for table projection_profile',''"),
    `${code}:QUALIFICATION_REFERENT_IS_NOT_FIXTURE_WRITABLE`,
  );
};

const inspectGate3M2ProofBundle = (bundle) => {
  inspectCandidateStoreSqlLexicalBoundaries(bundle.store, bundle.migration, bundle.runner);
  inspectGate3SchemaReferenceOwnership(bundle);
  inspectSqlAssertionStructure(bundle.sqlProof);
  inspectProofOracleOwnership(bundle.rustProof, bundle.sqlProof, bundle.store, bundle.migration);
  inspectGate3RequestContexts(bundle);
  inspectGate3RunnerStatus(bundle.runner);
  inspectGate3RunnerDenominators(bundle.runner);
  inspectGate3RunnerSelector(bundle.runner);
  inspectGate3ProofInventories(bundle);
  inspectM14CompleteIdentityOwnership(bundle);
  inspectM2CompleteProofDataflow(bundle);
  inspectPostReviewCandidateAuthority(bundle);
};

test('M01-M11 earliest owners close witness-as-command and private-shadow routes', () => {
  const baseline = Object.freeze({
    execution: text('crates/pc-provider-api/src/execution.rs'),
    providerTests: text('crates/pc-provider-api/src/validation/tests/provider.rs'),
    read: text('crates/pc-provider-api/src/validation/read.rs'),
    temporal: text('crates/pc-provider-api/src/validation/temporal.rs'),
    runtime: text('services/multi-rpc/src/runtime.rs'),
    state: text('services/multi-rpc/src/state.rs'),
    journal: text('services/multi-rpc/src/journal.rs'),
    event: text('services/multi-rpc/src/event.rs'),
    normalization: text('services/multi-rpc/src/normalization.rs'),
    broker: text('services/broker/src/lib.rs'),
  });
  inspectM01M11Owners(baseline);
  const rejects = (owner, before, after, expected) => {
    const changed = Object.freeze({
      ...baseline,
      [owner]: mutateExact(baseline[owner], before, after, expected),
    });
    assert.throws(() => inspectM01M11Owners(changed));
  };
  rejects(
    'execution',
    'derive_request_digest(&request)',
    'RequestDigest::new("caller-digest".to_owned())',
    'M01_CONTRACT',
  );
  rejects(
    'state',
    'elapsed_millis < threshold || self.has_agreement(observations)',
    'elapsed_millis == 0 || self.has_agreement(observations)',
    'M02',
  );
  rejects(
    'runtime',
    '|| command.anchor_digest != contract_anchor_digest',
    '|| false',
    'M05_PRE_SEND',
  );
  rejects(
    'journal',
    '|| evidence.provider_instance_id != prior.provider_instance_id',
    '|| false',
    'M09_RECONCILE',
  );
  rejects('event', 'valid_digests.len() > 1', 'valid_digests.len() > 2', 'M11');
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.m01M11CodeFirst);
});

test('M12-M15 migration and Store own stable partition identity and typed persistence', () => {
  assert.equal(
    hash('migrations/postgres/common-primitives.sql'),
    '9624e42dd0a301888be621146015b277921efa556fdd403fdeafbbc121e8f67e',
  );
  assert.equal(
    hash('migrations/postgres/candidate-index/0001_initial.sql'),
    'f25f3f390ab9519dac0b502ecb363dfc4176700ded103a3a0b32a6706b833f8f',
  );
  assert.equal(
    hash('migrations/postgres/candidate-index/0002_forward_contract.sql'),
    '42c7cd943ea8b02ea10a003fe223b5eb78e55ffc7a99d7db20e51196de52f005',
  );
  const owners = `${text('migrations/postgres/candidate-index/0003_gate3_candidate_contract.sql')}\n${text('services/indexer-adapter/src/store.rs')}`;
  for (const token of [
    'CREATE TABLE candidate.candidate_partition',
    'CREATE TABLE candidate.candidate_invalidation',
    'candidate_block_gate3_fields_required',
    'candidate_event_gate3_fields_required',
    'checkpoint_gate3_fields_required',
    'source_profile_immutable',
    'projection_profile_immutable',
    'projection_generation_immutable',
    'REVOKE INSERT,UPDATE,DELETE ON candidate.source_profile,candidate.projection_profile',
    'REVOKE INSERT,DELETE ON candidate.projection_generation',
    'GRANT SELECT,UPDATE ON candidate.projection_generation',
    'NOT VALID',
    'pub async fn register_partition',
    'ReplayedSameDigest',
    'QuarantinedDigestConflict',
    'BlockedSequenceGap',
    'QuarantinedPredecessorMismatch',
    'urn:openpc:candidate-partition:',
    'urn:openpc:candidate:',
  ])
    assert.match(owners, new RegExp(token, 'u'));
  assert.doesNotMatch(
    owners,
    /candidate\.(?:register_partition|lock_partition)\s*\(|SECURITY\s+DEFINER/iu,
  );
  assert.doesNotMatch(owners, /urn:openpc:candidate-invalidation:/u);
  assert.doesNotMatch(
    text('services/indexer-adapter/src/store.rs'),
    /urn:openpc:candidate-(?:batch|reorg):/u,
  );
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.m12M15DatabaseStructure);
});

test('runner limits cleanup to owned resources and pins the predecessor fixture', () => {
  assert.equal(
    hash('tests/fixtures/indexers/candidate_projection.sql'),
    '6703c93b68fe4e21edb7b6a4be7b6a9d23023d0967aeb60163f9c2f2ca7be1bc',
  );
  const runner = text('tests/integration/indexers/run-postgres18-gate3-proof.sh');
  for (const token of [
    'OPENPC_I06_GATE3_MODE',
    'predecessor-compatibility',
    'MIG-PREDECESSOR-V1',
    'postgres:18.6@sha256:7341002d',
    'trap cleanup EXIT',
  ]) {
    assert.match(runner, new RegExp(token.replace('.', '\\.'), 'u'));
  }
  assert.equal(runner.startsWith('#!/usr/bin/bash\n'), true);
  for (const token of [
    'openpc.i06.gate3.run-id=${RUN_ID}',
    'CONTAINER_CREATED=false',
    'NETWORK_CREATED=false',
    'VOLUME_CREATED=false',
    'OWNED_RESOURCE_NAME_COLLISION',
    'RUN_DIRECTORY_OWNERSHIP_REJECTED',
    'docker container rm --force "${CONTAINER_NAME}"',
    'docker network rm "${NETWORK_NAME}"',
    'docker volume rm "${VOLUME_NAME}"',
  ])
    assert.equal(runner.includes(token), true, token);
  assert.doesNotMatch(runner, /docker\s+(?:system|container|network|volume)\s+prune/u);
  assert.doesNotMatch(runner, /docker\s+rm\b/u);
  assert.equal((runner.match(/docker\s+(?:container|network|volume)\s+rm\b/gu) ?? []).length, 3);
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.m12M15RunnerResource);
});

test('Gate3 proof request contexts conform to immutable domains and runner status preserves cleanup truth', () => {
  const bundle = gate3M2ProofBundle();
  inspectGate3RequestContexts(bundle);
  inspectGate3RunnerStatus(bundle.runner);

  const pgIsReadyOnly = mutateExact(
    bundle.runner,
    [
      'if [[ "${POSTGRES_LOGS}" == *"${POSTGRES_INIT_COMPLETE_MARKER}"* ]] \\',
      '    && docker exec "${CONTAINER_NAME}" pg_isready -U postgres -d postgres >/dev/null 2>&1; then',
    ].join('\n'),
    'if docker exec "${CONTAINER_NAME}" pg_isready -U postgres -d postgres >/dev/null 2>&1; then',
    'RUNNER_FINAL_READINESS',
  );
  assert.throws(
    () => inspectGate3RunnerStatus(pgIsReadyOnly),
    /M2_RUNNER_FINAL_READINESS/u,
    'M2_RUNNER_FINAL_READINESS',
  );

  const repositoryLocalCargoTarget = mutateExact(
    bundle.runner,
    'export CARGO_TARGET_DIR',
    'CARGO_TARGET_DIR="${REPOSITORY_ROOT}/target"',
    'RUNNER_EXTERNAL_CARGO_TARGET_OWNER',
  );
  assert.throws(
    () => inspectGate3RunnerStatus(repositoryLocalCargoTarget),
    /M2_RUNNER_CARGO_TARGET_OWNERSHIP/u,
    'M2_RUNNER_CARGO_TARGET_OWNERSHIP',
  );
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.m12M15RequestContext);
});

test('M12-M15 SQL structural preflight rejects oracle drift without claiming runtime PASS', () => {
  const baseline = gate3M2ProofBundle();
  inspectGate3M2ProofBundle(baseline);

  const duplicateProjectionSourceBundle = withGate3M2Source(
    baseline,
    'rustProof',
    mutateExact(
      baseline.rustProof,
      '    let (valid_event_type, valid_address) = mutation.valid_identity();',
      '    sqlx::query("INSERT INTO candidate.source_profile");\n    let (valid_event_type, valid_address) = mutation.valid_identity();',
      'PROJECTION_IDENTITY_DUPLICATE_SOURCE',
    ),
  );
  assert.throws(
    () => inspectGate3M2ProofBundle(duplicateProjectionSourceBundle),
    /M2_PROJECTION_IDENTITY_SOURCE_OWNER/u,
    'M2_PROJECTION_IDENTITY_SOURCE_OWNER',
  );

  const fusedStoreBundle = withGate3M2Source(
    baseline,
    'store',
    mutateExact(
      baseline.store,
      'g.state::text\n           FROM candidate.projection_generation g',
      'g.state::textFROM candidate.projection_generation g',
      'STORE_SQL_LEXICAL_BOUNDARY',
    ),
  );
  assert.throws(
    () => inspectGate3M2ProofBundle(fusedStoreBundle),
    /M2_STORE_SQL_LEXICAL_BOUNDARY/u,
    'M2_STORE_SQL_LEXICAL_BOUNDARY',
  );

  const directPartitionLockBundle = withGate3M2Source(
    baseline,
    'store',
    mutateExact(
      baseline.store,
      'AND source_profile_id=$4 AND source_id=$5 AND partition_id=$6"#',
      'AND source_profile_id=$4 AND source_id=$5 AND partition_id=$6 FOR UPDATE"#',
      'PARTITION_LOCK_AUTHORITY',
    ),
  );
  assert.throws(
    () => inspectGate3M2ProofBundle(directPartitionLockBundle),
    /M2_PARTITION_LOCK_AUTHORITY/u,
    'M2_PARTITION_LOCK_AUTHORITY',
  );

  for (const drifted of [
    withGate3M2Source(
      baseline,
      'store',
      mutateRustFunctionExact(
        baseline.store,
        '    pub async fn persist_batch(',
        '\n    pub async fn invalidate_reorg(',
        'prior.state == "COMPLETE"',
        'true',
        'DURABLE_PREDECESSOR_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateExact(
        baseline.store,
        'new_anchor: provider_observed_anchor,',
        'new_anchor: request_anchor.clone(),',
        'REORG_OBSERVATION_ANCHOR_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateExact(
        baseline.store,
        'observation: (&ReadExecutionResult, &CandidateBatchMaterialV1)',
        'observation: (&RequestRouteWitnessV1, &CandidateBatchMaterialV1)',
        'REORG_RAW_WITNESS_REINTRODUCTION',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateExact(
        baseline.store,
        '        let selected = match witness.execution() {',
        '        if witness.attempts().iter().any(|attempt| attempt.resolution().is_none()) { return Err(CandidateStoreError::InvalidBinding); }\n        let selected = match witness.execution() {',
        'REORG_NONSELECTED_ATTEMPT_REJECTION',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateRustFunctionExact(
        baseline.store,
        'fn validate_reorg(',
        '\nfn decode_anchor_identity(',
        'old_block_hash == new_block_hash',
        'value.old_anchor.block_hash == value.new_anchor.block_hash',
        'REORG_STRING_IDENTITY_REINTRODUCTION',
      ),
    ),
    withGate3M2Source(
      baseline,
      'multiRpcRuntime',
      mutateExact(
        baseline.multiRpcRuntime,
        '                .provider_observed_anchor()',
        '                .map(|_| &request.anchor)',
        'NORMALIZED_PROVIDER_ANCHOR_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateRustFunctionExact(
        baseline.store,
        '    pub async fn persist_batch(',
        '\n    pub async fn invalidate_reorg(',
        '        lock_generation_root(&mut transaction, binding).await?;\n',
        '',
        'APPEND_GENERATION_LOCK_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateRustFunctionExact(
        baseline.store,
        '    pub async fn persist_batch(',
        '\n    pub async fn invalidate_reorg(',
        '        let checkpoint_state = read_partition_checkpoint_state_after_generation_lock(',
        '        lock_existing_append_children(&mut transaction, binding, registered.candidate_partition_id).await?;\n        let checkpoint_state = read_partition_checkpoint_state_after_generation_lock(',
        'APPEND_UNBOUNDED_CHILD_SCAN',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateExact(
        baseline.store,
        '             AND (c.batch_id=$5 OR c.batch_sequence=(\n               SELECT max(latest.batch_sequence) FROM candidate.checkpoint latest\n               WHERE latest.participant_id=$1 AND latest.privacy_domain_id=$2\n                 AND latest.projection_generation_id=$3 AND latest.candidate_partition_id=$4\n             ))\n',
        '',
        'APPEND_UNBOUNDED_CHECKPOINT_SCAN',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateRustFunctionExact(
        baseline.store,
        'async fn read_partition_checkpoint_state_after_generation_lock(',
        '\nasync fn lock_outbox_head(',
        '           ORDER BY c.checkpoint_kind,c.batch_sequence,c.checkpoint_id"#,',
        '           ORDER BY c.checkpoint_kind,c.batch_sequence,c.checkpoint_id FOR UPDATE OF c"#,',
        'APPEND_EARLY_CHECKPOINT_LOCK',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateRustFunctionExact(
        baseline.store,
        '    pub async fn invalidate_reorg(',
        '\n    pub async fn close',
        '               ORDER BY c.checkpoint_kind,c.batch_sequence,c.checkpoint_id"#,',
        '               ORDER BY c.checkpoint_kind,c.batch_sequence,c.checkpoint_id FOR UPDATE OF c"#,',
        'REORG_EARLY_CHECKPOINT_LOCK',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateExact(
        baseline.store,
        "                 AND c.state='COMPLETE' AND c.range_start <= $6::numeric AND c.range_end >= $5::numeric\n",
        '                 AND true\n',
        'REORG_UNBOUNDED_CHECKPOINT_SCAN',
      ),
    ),
    withGate3M2Source(
      baseline,
      'migration',
      mutateExact(
        baseline.migration,
        'RETURNS openpc.uuid_v7\nLANGUAGE plpgsql\nVOLATILE\nSECURITY INVOKER\nSET search_path = pg_catalog, candidate, openpc',
        'RETURNS openpc.uuid_v7\nLANGUAGE plpgsql\nVOLATILE\nSECURITY DEFINER\nSET search_path = pg_catalog, candidate, openpc',
        'SECURITY_DEFINER_REINTRODUCTION',
      ),
    ),
  ]) {
    assert.throws(
      () => inspectGate3M2ProofBundle(drifted),
      /M2_POST_REVIEW_CANDIDATE_AUTHORITY|M2_PARTITION_LOCK_AUTHORITY/u,
    );
  }

  const completeIdentityDriftBundles = [
    withGate3M2Source(
      baseline,
      'candidate',
      mutateRustFunctionExact(
        baseline.candidate,
        'fn validate_complete_durable_coverage(',
        '\nfn validate_batch_local_uniqueness(',
        '        || !batch.decode_failures.is_empty()\n',
        '',
        'COMPLETE_DECODE_GUARD',
      ),
    ),
    withGate3M2Source(
      baseline,
      'candidate',
      mutateRustFunctionExact(
        baseline.candidate,
        'fn validate_batch_local_uniqueness(',
        '\nfn authoritative_profile_data_class(',
        'event_logs.insert((decode_fixed_hex(transaction_hash, 32)?, *log_index))',
        'event_logs.insert((transaction_hash.as_bytes().to_vec(), *log_index))',
        'EVENT_LOG_LOCAL_IDENTITY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'candidate',
      mutateRustFunctionExact(
        baseline.candidate,
        'fn validate_supplied_block_identity_uniqueness(',
        '\nfn validate_batch_local_uniqueness(',
        '!decoded_block_keys.insert((block.block_number, decoded_block_hash))',
        '!decoded_block_keys.insert((block.block_number, block.canonical_block_hash.clone()))',
        'BLOCK_LOCAL_IDENTITY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'migration',
      mutateExact(
        baseline.migration,
        'CREATE UNIQUE INDEX candidate_event_state_call_uq',
        'CREATE INDEX candidate_event_state_call_uq',
        'STATE_CALL_DATABASE_IDENTITY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'migration0001',
      mutateExact(
        baseline.migration0001,
        'UNIQUE (projection_generation_id, transaction_hash, log_index),',
        'CHECK (transaction_hash IS NULL OR transaction_hash IS NOT NULL),',
        'EVENT_LOG_0001_IDENTITY_REMOVAL',
      ),
    ),
    withGate3M2Source(
      baseline,
      'migration',
      mutateExact(
        baseline.migration,
        'CREATE UNIQUE INDEX candidate_event_state_call_uq',
        "CREATE UNIQUE INDEX candidate_event_event_log_uq\n  ON candidate.candidate_event (projection_generation_id, transaction_hash, log_index)\n  WHERE record_kind = 'EVENT_LOG';\nCREATE UNIQUE INDEX candidate_event_state_call_uq",
        'EVENT_LOG_0003_DUPLICATE_REINTRODUCTION',
      ),
    ),
    withGate3M2Source(
      baseline,
      'rustProof',
      mutateExact(
        baseline.rustProof,
        'decode_failures: vec![],',
        'decode_failures: Vec::new(),',
        'COMPLETE_POSITIVE_FIXTURE',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateExact(
        baseline.store,
        "event_type=$2 AND aggregate_sequence=3 AND payload_json->>'batchId'='batch-1'",
        "event_type=$2 AND aggregate_sequence=3 AND jsonb_array_length(payload_json->'decodeFailures') >= 2",
        'NON_DURABLE_DECODE_SEAM',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "payload_json->>'authoritativeEmpty'='false'\n         AND payload_json->'predecessorBatchDigest'='null'::jsonb\n         AND payload_json->'decodeFailures'='[]'::jsonb",
        "payload_json->>'authoritativeEmpty'='false'\n         AND payload_json->'predecessorBatchDigest'='null'::jsonb\n         AND payload_json->'decodeFailures'=jsonb_build_array(jsonb_build_object('sourceId','source'))",
        'PERSISTED_COMPLETE_CHECKPOINT',
      ),
    ),
  ];
  for (const drifted of completeIdentityDriftBundles) {
    assert.throws(
      () => inspectGate3M2ProofBundle(drifted),
      /M2_COMPLETE_IDENTITY_OWNER/u,
      'M2_COMPLETE_IDENTITY_OWNER',
    );
  }

  const schemaReferenceDriftCases = [
    {
      label: 'SCHEMA_REFERENCE_STORE',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'store',
          mutateExact(
            bundle.store,
            'const INVALIDATED_SCHEMA: &str = "https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateInvalidated";',
            'const INVALIDATED_SCHEMA: &str = "https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateChanged";',
            'SCHEMA_REFERENCE_STORE',
          ),
        ),
    },
    {
      label: 'SCHEMA_REFERENCE_DOMAIN',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'migration',
          mutateExact(
            bundle.migration,
            String.raw`OR VALUE ~ '^https://schemas\.openpc\.local/[A-Za-z0-9._~!$&''()*+,;=:@%/-]+#/\$defs/[A-Za-z][A-Za-z0-9]*$'`,
            String.raw`OR VALUE ~ '^https://schemas\.openpc\.local/[A-Za-z0-9._~!$&''()*+,;=:@%/-]+#/defs/[A-Za-z][A-Za-z0-9]*$'`,
            'SCHEMA_REFERENCE_DOMAIN',
          ),
        ),
    },
    {
      label: 'SCHEMA_REFERENCE_MIGRATION_SIGNATURE',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'migration',
          mutateExact(
            bundle.migration,
            'p_schema_uri candidate.schema_reference,',
            'p_schema_uri openpc.schema_uri,',
            'SCHEMA_REFERENCE_MIGRATION_SIGNATURE',
          ),
        ),
    },
    {
      label: 'SCHEMA_REFERENCE_RUNNER_SIGNATURE',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'runner',
          mutateExact(
            bundle.runner,
            "    'candidate.emit_outbox_event(openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,openpc.event_type,candidate.schema_reference,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes)'",
            "    'candidate.emit_outbox_event(openpc.uuid_v7,openpc.uuid_v7,text,openpc.uuid_v7,openpc.openpc_urn,openpc.openpc_urn,openpc.event_type,openpc.schema_uri,openpc.uuid_v7,openpc.uuid_v7,openpc.cbor_payload,jsonb,openpc.sha256_bytes)'",
            'SCHEMA_REFERENCE_RUNNER_SIGNATURE',
          ),
        ),
    },
    {
      label: 'SCHEMA_REFERENCE_RUNNER_ACL',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'runner',
          mutateExact(
            bundle.runner,
            "       AND acl.grantee=0 AND acl.privilege_type='EXECUTE'\n  ) THEN\n    RAISE EXCEPTION 'I06_GATE3_RUNTIME_FUNCTION_PUBLIC_EXECUTE';",
            "       AND acl.grantee=1 AND acl.privilege_type='EXECUTE'\n  ) THEN\n    RAISE EXCEPTION 'I06_GATE3_RUNTIME_FUNCTION_PUBLIC_EXECUTE';",
            'SCHEMA_REFERENCE_RUNNER_ACL',
          ),
        ),
    },
    {
      label: 'SCHEMA_REFERENCE_SQL_PROOF',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateInvalidated',
            'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCandidateChanged',
            'SCHEMA_REFERENCE_SQL_PROOF',
          ),
        ),
    },
    {
      label: 'SCHEMA_REFERENCE_ASYNCAPI',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'asyncapi',
          mutateExact(
            bundle.asyncapi,
            'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCheckpointCompleted',
            'https://schemas.openpc.local/event-payloads.schema.json#/$defs/IndexerProjectionCheckpointChanged',
            'SCHEMA_REFERENCE_ASYNCAPI',
          ),
        ),
    },
  ];
  for (const { label, mutate } of schemaReferenceDriftCases) {
    const mutatedBundle = mutate(baseline);
    assert.throws(
      () => inspectGate3M2ProofBundle(mutatedBundle),
      /M2_SCHEMA_REFERENCE_OWNERSHIP/u,
      label,
    );
  }

  const compositeIdentityDriftBundles = [
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "SELECT 1 FROM candidate.candidate_partition cp JOIN candidate.outbox_event oe\n    ON oe.aggregate_type='candidate-partition'\n   AND oe.aggregate_id=cp.candidate_partition_id",
        'SELECT 1 FROM candidate.candidate_partition cp JOIN candidate.outbox_event oe USING (candidate_partition_id)',
        'SQL_OUTBOX_PARTITION_JOIN_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "RAISE EXCEPTION 'I06_GATE3_PRIMARY_PARTITION_IDENTITY_COUNT|%', partition_match_count;\n  END IF;\n  SELECT candidate_partition_id INTO STRICT partition_uuid\n    FROM candidate.candidate_partition\n   WHERE participant_id='018f47a5-4a58-7b21-8f3a-111111111111'\n     AND privacy_domain_id='018f47a5-4a58-7b21-8f3a-222222222222'\n     AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555'\n     AND source_profile_id='018f47a5-4a58-7b21-8f3a-333333333333'\n     AND source_id='source' AND partition_id='partition';",
        "RAISE EXCEPTION 'I06_GATE3_PRIMARY_PARTITION_IDENTITY_COUNT|%', partition_match_count;\n  END IF;\n  SELECT candidate_partition_id INTO STRICT partition_uuid\n    FROM candidate.candidate_partition\n   WHERE source_id='source' AND partition_id='partition';",
        'SQL_PRIMARY_PARTITION_WEAK_SELECTOR',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "        'UPDATE candidate.candidate_event SET %s WHERE candidate_partition_id=%L::uuid AND projection_generation_id=%L::uuid AND record_kind=''EVENT_LOG'' AND record_id=''record-1-1''',",
        "        'UPDATE candidate.candidate_event SET %s WHERE record_id=''record-1-1''',",
        'SQL_UNQUALIFIED_FIELD_MUTATION',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "payload_json->>'candidateDigest'='sha256:'||encode((SELECT normalized_digest FROM candidate.candidate_event WHERE candidate_event_id=candidate_one_uuid AND candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555'),'hex')\n         AND payload_json->>'sourceCursorDigest'='sha256:'||encode((SELECT position_digest FROM candidate.checkpoint WHERE candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555' AND batch_id='batch-1' AND batch_sequence=1),'hex')",
        "payload_json->>'candidateDigest'='sha256:'||encode((SELECT normalized_digest FROM candidate.candidate_event WHERE candidate_event_id=candidate_one_uuid AND candidate_partition_id=partition_uuid AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555'),'hex')\n         AND payload_json->>'sourceCursorDigest'='sha256:'||encode((SELECT position_digest FROM candidate.checkpoint WHERE batch_id='batch-1'),'hex')",
        'SQL_UNQUALIFIED_SCALAR_SUBQUERY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "SELECT pg_temp.i06_assert('I06-G3-M15-I21-N-INVALIDATION-ID', (\n  SELECT count(*)=1\n    FROM candidate.candidate_invalidation ci\n    JOIN candidate.outbox_event oe\n      ON oe.aggregate_type='candidate-partition'\n     AND oe.aggregate_id=ci.candidate_partition_id\n     AND oe.aggregate_sequence=5\n     AND oe.event_type='io.openpc.indexer.projection.candidate.invalidated.v1'\n     AND oe.payload_json->>'invalidationId'=ci.candidate_invalidation_id::text",
        "SELECT pg_temp.i06_assert('I06-G3-M15-I21-N-INVALIDATION-ID', (\n  SELECT count(*)=1\n    FROM candidate.candidate_invalidation ci\n    JOIN candidate.outbox_event oe\n      ON oe.event_type='io.openpc.indexer.projection.candidate.invalidated.v1'",
        'SQL_INVALIDATION_OUTBOX_CROSS_JOIN',
      ),
    ),
  ];
  for (const drifted of compositeIdentityDriftBundles) {
    assert.throws(
      () => inspectGate3M2ProofBundle(drifted),
      /M2_SQL_PROOF_COMPOSITE_IDENTITY/u,
      'M2_SQL_PROOF_COMPOSITE_IDENTITY',
    );
  }

  const completeDataflowDriftBundles = [
    withGate3M2Source(
      baseline,
      'runner',
      mutateExact(
        baseline.runner,
        "     AND source_profile_id='018f47a5-4a58-7b21-8f3a-333333333333'\n     AND source_id='source' AND partition_id='partition';\n  IF candidate_partition_uuid::text",
        "     AND source_id='source' AND partition_id='partition';\n  IF candidate_partition_uuid::text",
        'RUNNER_PREDECESSOR_FULL_IDENTITY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'rustProof',
      mutateExact(
        baseline.rustProof,
        'let partition = take_exactly_one(partition_rows, "primary-candidate-partition")?;',
        'let partition = partition_rows.into_iter().next().ok_or("partial partition")?;',
        'RUST_PARTITION_CARDINALITY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateRustFunctionExact(
        baseline.sqlProof,
        'CREATE FUNCTION pg_temp.i06_require_exact_rejection(',
        "\n\n\nBEGIN;\nSELECT openpc.set_request_context(\n  'PARTICIPANT',",
        '      actual_sqlstate = RETURNED_SQLSTATE,\n      actual_message = MESSAGE_TEXT,\n      actual_detail = PG_EXCEPTION_DETAIL;',
        '      actual_sqlstate = RETURNED_SQLSTATE;',
        'SQL_PREREQUISITE_DIAGNOSTICS',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "         AND payload_json->>'predecessorBatchDigest' IS NOT NULL\n         AND payload_json->>'authority'='CANDIDATE_ONLY') <> 1 THEN",
        "         AND payload_json->>'predecessorBatchDigest' IS NOT NULL) <> 1 THEN",
        'SQL_EMPTY_CHECKPOINT_AUTHORITY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'store',
      mutateExact(
        baseline.store,
        "AND event_type=$2 AND aggregate_sequence=3 AND payload_json->>'batchId'='batch-1'",
        "AND event_type=$2 ORDER BY aggregate_sequence LIMIT 1 AND payload_json->>'batchId'='batch-1'",
        'STORE_INTERNAL_CHECKPOINT_CARDINALITY',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "candidate_partition_id=''018f47a5-4a58-7b21-8f3a-d10000000001''::uuid",
        'candidate_partition_id=(SELECT gen_random_uuid())',
        'SQL_PREREQUISITE_UUID_SCALAR_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.candidate_event.removed_at'",
        "'P0001','DATA-6020-IMMUTABLE-ROW','candidate.candidate_event'",
        'SQL_REMOVED_AT_DIAGNOSTIC_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'sqlProof',
      mutateExact(
        baseline.sqlProof,
        "subject=''urn:openpc:candidate-partition:018f47a5-4a58-7b21-8f3a-d40000000001''::openpc.openpc_urn",
        "subject=(''urn:openpc:candidate-partition:''||repeat(''f'',64))::openpc.openpc_urn",
        'SQL_OUTBOX_SUBJECT_SCALAR_OWNER',
      ),
    ),
    withGate3M2Source(
      baseline,
      'rustProof',
      mutateExact(
        baseline.rustProof,
        "WHERE aggregate_type='candidate-partition' AND aggregate_id=$1 AND aggregate_sequence=5 AND event_type='io.openpc.indexer.projection.candidate.invalidated.v1' AND payload_json->>'invalidationId'=$2",
        "WHERE aggregate_type='candidate-partition' AND aggregate_id=$1 AND event_type='io.openpc.indexer.projection.candidate.invalidated.v1'",
        'RUST_INVALIDATION_OCCURRENCE_OWNER',
      ),
    ),
  ];
  for (const drifted of completeDataflowDriftBundles) {
    assert.throws(
      () => inspectGate3M2ProofBundle(drifted),
      /M2_COMPLETE_PROOF_DATAFLOW/u,
      'M2_COMPLETE_PROOF_DATAFLOW',
    );
  }

  const matrix = [
    {
      id: 'VM01',
      code: 'M2_SQL_TERMINAL_COUNT_VALUE',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            'WHERE passed) <> 29 THEN',
            'WHERE passed) <> 28 THEN',
            'VM01',
          ),
        ),
    },
    {
      id: 'VM02',
      code: 'M2_SQL_TERMINAL_COUNT_FILTER',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(bundle.sqlProof, 'WHERE passed) <> 29 THEN', ') <> 29 THEN', 'VM02'),
        ),
    },
    {
      id: 'VM03',
      code: 'M2_SQL_TERMINAL_COUNT_SOURCE',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            "FROM pg_temp.i06_gate3_assertion;\nSELECT 'I06_GATE3_ASSERTION|SQL_DATABASE|'",
            "FROM pg_temp.i06_wrong_assertion;\nSELECT 'I06_GATE3_ASSERTION|SQL_DATABASE|'",
            'VM03',
          ),
        ),
    },
    {
      id: 'VM04',
      code: 'M2_SQL_COUNT_OWNER',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            'I06_GATE3_ASSERTION_COUNT|SQL_DATABASE|',
            'I06_GATE3_ASSERTION_COUNT|WRONG_OWNER|',
            'VM04',
          ),
        ),
    },
    {
      id: 'VM05',
      code: 'M2_SQL_COUNT_DYNAMIC',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            "SELECT 'I06_GATE3_ASSERTION_COUNT|SQL_DATABASE|'||count(*)||'|PASS'\nFROM pg_temp.i06_gate3_assertion;",
            "SELECT 'I06_GATE3_ASSERTION_COUNT|SQL_DATABASE|29|PASS';",
            'VM05',
          ),
        ),
    },
    {
      id: 'VM06',
      code: 'M2_SQL_ID_SET',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            "'I06-G3-M15-I20-N-CALLER-UUID'",
            "'I06-G3-M15-I20-N-CALLER-UUID-MISSING'",
            'VM06',
          ),
        ),
    },
    {
      id: 'VM07',
      code: 'M2_SQL_ID_UNIQUE',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            'DO $assertion_count$',
            "SELECT pg_temp.i06_assert('I06-G3-M12-I01-N-CROSS-TENANT',true);\n\nDO $assertion_count$",
            'VM07',
          ),
        ),
    },
    {
      id: 'VM08',
      code: 'M2_SQL_ASSERTION_PRIMARY_KEY',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          `${mutateExact(
            bundle.sqlProof,
            'assertion_id text PRIMARY KEY',
            'assertion_id text UNIQUE',
            'VM08',
          )}\n-- I06_GATE3_ASSERTION_COUNT|SQL_DATABASE|29|PASS\n`,
        ),
    },
    {
      id: 'VM09',
      code: 'M2_RUST_RANGE_PARTITION',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'rustProof',
          mutateExact(
            bundle.rustProof,
            'start: 31,\n                    end: RangeEndV1::Inclusive(40)',
            'start: 30,\n                    end: RangeEndV1::Inclusive(40)',
            'VM09',
          ),
        ),
    },
    {
      id: 'VM10',
      code: 'M2_RUST_RANGE_PARTITION',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'rustProof',
          mutateExact(
            bundle.rustProof,
            'start: 31,\n                    end: RangeEndV1::Inclusive(40)',
            'start: 32,\n                    end: RangeEndV1::Inclusive(40)',
            'VM10',
          ),
        ),
    },
    {
      id: 'VM11',
      code: 'M2_RUST_VARIANT_OWNER',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'rustProof',
          mutateExact(
            bundle.rustProof,
            'records[0].identity = CandidateRecordIdentityV1::StateCall',
            'profile.method_data_classes[0].data_class = "STATE_CALL".into();\n    records[0].identity = CandidateRecordIdentityV1::StateCall',
            'VM11',
          ),
        ),
    },
    {
      id: 'VM12',
      code: 'M2_INVALIDATION_DB_UUID_OWNER',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            "pg_get_expr(def.adbin,def.adrelid)='uuidv7()'",
            "NOT has_column_privilege(current_user,'candidate.candidate_invalidation','candidate_invalidation_id','UPDATE')",
            'VM12',
          ),
        ),
    },
    {
      id: 'VM13',
      code: 'M2_SQL_REJECTION_DIAGNOSTICS',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateRustFunctionExact(
            bundle.sqlProof,
            'CREATE FUNCTION pg_temp.i06_reject(',
            '\n\nCREATE FUNCTION pg_temp.i06_require_exact_rejection(',
            'GET STACKED DIAGNOSTICS',
            '-- GET STACKED DIAGNOSTICS',
            'VM13',
          ),
        ),
    },
    {
      id: 'VM14',
      code: 'M2_SQL_CANDIDATE_EVENT_COUNT',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            "candidate.candidate_event\n       WHERE candidate_partition_id=partition_uuid\n         AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555') <> 2",
            "candidate.candidate_event\n       WHERE candidate_partition_id=partition_uuid\n         AND projection_generation_id='018f47a5-4a58-7b21-8f3a-555555555555') <> 1",
            'VM14',
          ),
        ),
    },
    {
      id: 'VM15',
      code: 'M2_SQL_OUTBOX_AUTHORITY_COUNT',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            'authority_eligible=false) <> 5',
            'authority_eligible=false) <> 4',
            'VM15',
          ),
        ),
    },
    {
      id: 'VM16',
      code: 'M2_SQL_INVALIDATION_SEQUENCE',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            "aggregate_id=partition_uuid\n         AND aggregate_sequence=5\n         AND event_type='io.openpc.indexer.projection.candidate.invalidated.v1'",
            "aggregate_id=partition_uuid\n         AND aggregate_sequence=4\n         AND event_type='io.openpc.indexer.projection.candidate.invalidated.v1'",
            'VM16',
          ),
        ),
    },
    {
      id: 'VM17',
      code: 'M2_SQL_AFFECTED_ID_ORDER',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'sqlProof',
          mutateExact(
            bundle.sqlProof,
            "jsonb_agg('urn:openpc:candidate:'||candidate_event_id::text ORDER BY record_sequence,candidate_event_id)",
            "jsonb_build_array('urn:openpc:candidate:'||candidate_one_uuid)",
            'VM17',
          ),
        ),
    },
    {
      id: 'VM18',
      code: 'M2_RUST_CANDIDATE_ERROR_TYPED_RESULT',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'rustProof',
          mutateRustFunctionExact(
            bundle.rustProof,
            'fn require_candidate_error<T>(',
            '\nfn require_outcome(',
            'I06_GATE3_TYPED_RESULT_MISMATCH',
            'I06_GATE3_BOOLEAN_ONLY_RESULT',
            'VM18',
          ),
        ),
    },
    {
      id: 'VM19',
      code: 'M2_RUST_OUTCOME_TYPED_RESULT',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'rustProof',
          mutateRustFunctionExact(
            bundle.rustProof,
            'fn require_outcome(',
            '\nfn require_missing_field(',
            'I06_GATE3_TYPED_RESULT_MISMATCH',
            'I06_GATE3_BOOLEAN_ONLY_RESULT',
            'VM19',
          ),
        ),
    },
    {
      id: 'VM20',
      code: 'M2_ACTION_INTENT_DOMAIN',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'runner',
          mutateExact(bundle.runner, 'ACT-CANDIDATE_WRITE-V1', 'ACT-CANDIDATE-WRITE-V1', 'VM20'),
        ),
    },
    {
      id: 'VM21',
      code: 'M2_RUNNER_STATUS_OWNERSHIP',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'runner',
          mutateExact(
            bundle.runner,
            'local WORKLOAD_STATUS=$?',
            'local LOST_WORKLOAD_STATUS=$?',
            'VM21',
          ),
        ),
    },
    {
      id: 'VM22',
      code: 'M2_RUNNER_ALL_ID_SET',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'runner',
          mutateExact(
            bundle.runner,
            'M12-I01|P N-PARTICIPANT N-PRIVACY N-CROSS-TENANT',
            'M12-I01|P N-PARTICIPANT N-PRIVACY-MISSING N-CROSS-TENANT',
            'VM22',
          ),
        ),
    },
    {
      id: 'VM23',
      code: 'M2_RUNNER_SQL_ID_SET',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'runner',
          mutateExact(
            bundle.runner,
            'I06-G3-M15-I21-N-INVALIDATION-ID',
            'I06-G3-M15-I21-N-INVALIDATION-ID-MISSING',
            'VM23',
          ),
        ),
    },
    {
      id: 'VM24',
      code: 'M2_RUNNER_RUNTIME_SELECTOR',
      mutate: (bundle) =>
        withGate3M2Source(
          bundle,
          'runner',
          mutateExact(
            bundle.runner,
            "--test-name-pattern='M12-M15 runtime evidence closes the exact 170-ID bijection from complete runner logs'",
            "--test-name-pattern='M12-M15 runtime evidence closes the exact 170-ID bijection from incomplete runner logs'",
            'VM24',
          ),
        ),
    },
  ];
  assert.equal(matrix.length, 24, 'M2_VALIDATION_MUTATION_MATRIX');
  assert.equal(new Set(matrix.map(({ id }) => id)).size, 24, 'M2_VALIDATION_MUTATION_MATRIX');
  for (const { id, code, mutate } of matrix) {
    const mutatedBundle = mutate(baseline);
    assert.notEqual(mutatedBundle, baseline, `${id}_IMMUTABLE_BUNDLE`);
    assert.throws(
      () => inspectGate3M2ProofBundle(mutatedBundle),
      new RegExp(code, 'u'),
      `${id}:${code}`,
    );
  }

  const generatedRust = text('generated/rust/json-schema/openpc_contracts.rs');
  const generatedTypescript = text('generated/typescript/json-schema/event-payloads.d.ts');
  for (const typeName of [
    'IndexerProjectionCandidateObserved',
    'IndexerProjectionCheckpointCompleted',
    'IndexerProjectionCandidateInvalidated',
  ]) {
    assert.match(generatedRust, new RegExp(`struct EventPayloads${typeName}`, 'u'));
    assert.match(generatedTypescript, new RegExp(`export interface ${typeName}`, 'u'));
  }
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.m12M15SqlPreflight);
});

test('M12-M15 runtime evidence closes the exact 170-ID bijection from complete runner logs', (context) => {
  const rustLog = process.env.OPENPC_I06_GATE3_RUST_PROOF_LOG;
  const storeLog = process.env.OPENPC_I06_GATE3_STORE_INTERNAL_PROOF_LOG;
  const sqlLog = process.env.OPENPC_I06_GATE3_SQL_PROOF_LOG;
  const suppliedLogCount = [rustLog, storeLog, sqlLog].filter(Boolean).length;
  if (suppliedLogCount === 0) {
    context.skip('real runner logs were not supplied');
    return;
  }
  assert.equal(suppliedLogCount, 3, 'all three proof logs are required together');

  const expectedSet = new Set(assertionIds());
  const expectedRustBinary = new Set(
    [...expectedSet].filter((id) => !SQL_DATABASE_IDS.has(id) && !STORE_INTERNAL_IDS.has(id)),
  );
  const countLines = (path) =>
    text(path)
      .split('\n')
      .filter((line) => line.startsWith('I06_GATE3_ASSERTION_COUNT|'));
  assert.deepEqual(countLines(rustLog), ['I06_GATE3_ASSERTION_COUNT|RUST_STORE_BINARY|138|PASS']);
  assert.deepEqual(countLines(sqlLog), ['I06_GATE3_ASSERTION_COUNT|SQL_DATABASE|29|PASS']);

  const rustBinaryIds = assertionOutputIds(rustLog, 'RUST_STORE');
  const storeRuntimeIds = assertionOutputIds(storeLog, 'RUST_STORE');
  const sqlRuntimeIds = assertionOutputIds(sqlLog, 'SQL_DATABASE');
  assert.equal(rustBinaryIds.length, 138);
  assert.equal(storeRuntimeIds.length, 3);
  assert.equal(sqlRuntimeIds.length, 29);
  assert.deepEqual(sorted(rustBinaryIds), sorted(expectedRustBinary));
  assert.deepEqual(sorted(storeRuntimeIds), sorted(STORE_INTERNAL_IDS));
  assert.deepEqual(sorted(sqlRuntimeIds), sorted(SQL_DATABASE_IDS));
  const merged = [...rustBinaryIds, ...storeRuntimeIds, ...sqlRuntimeIds];
  assert.equal(merged.length, 170);
  assert.equal(new Set(merged).size, 170);
  assert.deepEqual(sorted(merged), sorted(expectedSet));

  const schema = json('schemas/json/event-payloads.schema.json');
  const shared = json('schemas/json/shared-primitives.schema.json');
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  addFormats(ajv);
  ajv.addSchema(shared, 'shared-primitives.schema.json');
  ajv.addSchema(schema, 'event-payloads.schema.json');
  const cases = generatedPayloadCases(rustLog);
  assert.equal(cases.filter(({ kind }) => kind === 'I06_GATE3_GENERATED_PAYLOAD').length, 3);
  assert.equal(cases.filter(({ kind }) => kind === 'I06_GATE3_GENERATED_NEGATIVE').length, 2);
  for (const proofCase of cases) {
    const validate = ajv.getSchema(`event-payloads.schema.json#/$defs/${proofCase.schema}`);
    assert.ok(validate, proofCase.schema);
    const valid = validate(proofCase.value);
    if (proofCase.kind === 'I06_GATE3_GENERATED_PAYLOAD') {
      assert.equal(valid, true, JSON.stringify(validate.errors));
      assert.deepEqual(JSON.parse(JSON.stringify(proofCase.value)), proofCase.value);
    } else {
      assert.equal(valid, false, proofCase.assertionId);
    }
  }
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.runtime170);
});

test('single material authority and streamed transports are closed at production owners', () => {
  const candidate = text('services/indexer-adapter/src/candidate.rs');
  const store = text('services/indexer-adapter/src/store.rs');
  const explorer = text('services/explorer-adapter/src/runtime.rs');
  const multiRpc = text('services/multi-rpc/src/runtime.rs');
  assert.match(candidate, /pub struct CandidateBatchMaterialV1 \{\s+profile:/u);
  assert.doesNotMatch(candidate, /pub (?:profile|plan|batch|blocks|records|authoritative_empty):/u);
  assert.match(candidate, /pub fn try_new\(/u);
  assert.doesNotMatch(candidate, /ValidatedCandidatePersistenceV1/u);
  assert.match(store, /persist_batch\(\s*&self,\s*material: &CandidateBatchMaterialV1/u);
  assert.match(explorer, /response\.chunk\(\)/u);
  assert.match(explorer, /max_page_bytes\s+\.min\(self\.profile\.limits\.max_response_bytes\)/u);
  assert.match(multiRpc, /contract\.effective_deadline_millis\(\)/u);
  assert.match(multiRpc, /contract\s+\.provider_limits\(&provider_key\)/u);
  assert.equal((multiRpc.match(/response\.chunk\(\)/gu) ?? []).length, 2);
  assert.doesNotMatch(multiRpc, /response\.bytes\(\)/u);
  assert.doesNotMatch(
    [candidate, store, explorer, multiRpc, text('services/multi-rpc/src/error.rs')].join('\n'),
    /#\[allow\(/u,
  );
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.materialAndStreamOwners);
});

test('M16-M21 Explorer, official Graph and managed SubQuery boundaries are exact', () => {
  const explorer = text('services/explorer-adapter/src/runtime.rs');
  assert.match(
    explorer,
    /pub struct LocalExplorerProjectionShapeV1 \{[\s\S]*?_page: ExplorerCandidatePageV1/u,
  );
  assert.match(explorer, /fn parse_strict_json\(bytes: &\[u8\], max_depth: u64\)/u);
  assert.match(explorer, /duplicate JSON object member/u);
  assert.match(explorer, /pub struct LocalFixtureExplorerRuntimeV1/u);
  assert.match(explorer, /pub fn for_i06_candidate_page/u);
  assert.doesNotMatch(
    explorer,
    /QualifiedExplorerConfigurationSourceV1|pub fn from_qualified_source/u,
  );
  for (const relation of [
    'configuration_projection',
    'let profile = crate::local_fixture_config::profile()',
    '"endpointFingerprint"',
    '"secretReference"',
    '"resolvedSecretVersion"',
    '"resolvedSecretFingerprint"',
    '"configurationGeneration"',
    '"requestBudget"',
  ])
    assert.ok(explorer.includes(relation), `M16_CONFIGURATION_OWNER_${relation}`);
  assert.match(
    explorer,
    /let resolved_secret_fingerprint = digest_hex\(secret\.expose_secret\(\)\.as_bytes\(\)\)/u,
  );
  assert.doesNotMatch(explorer, /pub fn new\(|pub fn page\(/u);
  assert.doesNotMatch(explorer, /ExplorerPersistenceContext|persist_candidates|CandidateStore/u);
  assert.doesNotMatch(text('services/explorer-adapter/Cargo.toml'), /openpc-indexer-adapter/u);
  const owners = [
    explorer,
    text('services/thegraph-adapter/src/lib.rs'),
    text('services/thegraph-adapter/src/manifest.rs'),
    text('services/subquery-adapter/src/lib.rs'),
  ].join('\n');
  for (const token of [
    'explorer_authoritative_empty_requires_affirmative_complete_coverage',
    'explorer_handoff_preserves_identity_order_sequence_and_provenance',
    'native_event_only_project_parses_exact_fixture',
    'native_event_only_project_rejects_closed_negative_corpus',
    'native_event_only_project_projects_only_selected_exact_candidate',
    'graph_runtime_remains_external_candidate_only',
    'managed_subquery_is_future_absent',
  ])
    assert.match(owners, new RegExp(token, 'u'));
  const fixtures = new Map([
    [
      'tests/fixtures/thegraph/i06-gate3-event-only/subgraph.yaml',
      '41fee0e2b23dcc6953a805d4b9fab039f318ff7b24b27745a45897f6a02ac253',
    ],
    [
      'tests/fixtures/thegraph/i06-gate3-event-only/schema.graphql',
      '3145077ee00795f85ec745a9c189d447b17654b2e7e2e3c32bc0f4fa9764f6a2',
    ],
    [
      'tests/fixtures/thegraph/i06-gate3-event-only/abis/LocalToken.json',
      '2f2759d4c0b7c368a18f66eddf6e083b664e9aa564f890879c3181b540287b7c',
    ],
    [
      'tests/fixtures/thegraph/i06-gate3-event-only/src/mapping.ts',
      '7f4e12e6b15f9c75813ce59d2bf2adc8bdb2943c2b8cc953fdc4315f3fa4b459',
    ],
  ]);
  for (const [path, expected] of fixtures) assert.equal(hash(path), expected, path);
  const corpus = createHash('sha256');
  for (const path of [...fixtures.keys()].sort()) {
    corpus.update(path.replace('tests/fixtures/thegraph/i06-gate3-event-only/', ''));
    corpus.update(Buffer.from([0]));
    corpus.update(Buffer.from(hash(path), 'hex'));
  }
  assert.equal(
    corpus.digest('hex'),
    '48ab5051586950ed881304c59561861617ed113d9b6cf690735c22cd278816bd',
  );
  const graphOwner = text('services/thegraph-adapter/src/manifest.rs');
  for (const token of [
    'fixture_digests()',
    'sha256(bytes)',
    'CONFORMANCE_RECEIPT_DIGEST',
    'c008bb300d1631240f88eb19a85a8b5f82b2efa654c155d293ea814ef03a3d20',
  ])
    assert.match(graphOwner, new RegExp(token.replace(/[()]/gu, '\\$&'), 'u'));
  for (const stale of [
    '82d1dac23b65c8caddd804e3a65f7f3fe04b66e4a98913d41f09f8f35d4283a8',
    'ea5b0a7aa2c65202b56a4f93642046ceb5692279532eee9d6fcc034e37f61f8b',
    '0a360bff4ef1cc143595c7e0c252e9d2effc0b15b8bfa79e97b645d5065ed611',
    'c7e25cef5480a82101a5996869da1329016e93ae159f74f174a3926e6b0cf08e',
  ])
    assert.doesNotMatch(graphOwner, new RegExp(stale, 'u'));
  assert.match(
    graphOwner,
    /pub struct NativeEventOnlyProjectV1 \{\s+client: ClientIndexerProfileV1,\s+plan: ProjectionPlanV1,\s+manifest: TheGraphManifestProfileV1,\s+\}/u,
  );
  assert.doesNotMatch(graphOwner, /pub struct NativeTransferLogV1/u);
  for (const relation of [
    "source: SelectedCanonicalReadV1<'_>",
    'source.normalized_response()',
    'source.response_evidence_digest()',
    'normalized.records()',
    'record.transaction_hash().to_vec()',
    'record.log_index().to_be_bytes()',
  ])
    assert.ok(graphOwner.includes(relation), relation);
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.m16M21StaticApiFixture);
});

test('wire contracts are closed and ordered by candidate partition', () => {
  const defs = json('schemas/json/event-payloads.schema.json').$defs;
  assert.deepEqual(
    Object.keys(defs.IndexerProjectionCandidateInvalidated.properties).sort(),
    [
      'affectedCandidateIds',
      'affectedRange',
      'authority',
      'candidatePartitionId',
      'invalidationId',
      'newAnchor',
      'oldAnchor',
      'reorgEvidenceDigest',
    ].sort(),
  );
  assert.equal(defs.IndexerProjectionCheckpointCompleted.additionalProperties, false);
  assert.deepEqual(Object.keys(defs.CandidateDecodeFailureV1.properties).sort(), [
    'errorDigest',
    'evidenceDigest',
    'sequence',
    'sourceId',
  ]);
  assert.deepEqual([...defs.CandidateDecodeFailureV1.required].sort(), [
    'errorDigest',
    'evidenceDigest',
    'sequence',
    'sourceId',
  ]);
  assert.equal(defs.CandidateDecodeFailureV1.additionalProperties, false);
  assert.equal(
    defs.IndexerProjectionCandidateInvalidated.properties.invalidationId.$ref,
    'shared-primitives.schema.json#/$defs/UuidV7',
  );
  assert.equal(
    defs.IndexerProjectionCheckpointCompleted.properties.decodeFailures.items.$ref,
    '#/$defs/CandidateDecodeFailureV1',
  );
  assert.equal(
    defs.IndexerProjectionCandidateInvalidated.properties.affectedCandidateIds.minItems,
    undefined,
  );
  assert.equal(
    defs.IndexerProjectionCandidateInvalidated.properties.affectedCandidateIds.uniqueItems,
    true,
  );
  assert.match(
    text('generated/typescript/json-schema/event-payloads.d.ts'),
    /affectedCandidateIds: CandidateUrnV1\[\];/u,
  );
  const asyncapi = text('schemas/asyncapi/openpc-events.asyncapi.yaml');
  for (const token of [
    'io.openpc.indexer.projection.checkpoint.completed.v1',
    'io.openpc.indexer.projection.candidate.invalidated.v1',
    'x-openpc-ordering-key: candidatePartitionId',
    'x-openpc-producer: LS-INDEXER-MANAGER',
    'LS-FACT-BRIDGE',
  ])
    assert.match(asyncapi, new RegExp(token, 'u'));
  recordNodePrerequisiteProof(NODE_PREREQUISITE_PROOFS.wireContracts);
});

test('complete prerequisite graph emits exactly 63 Phase-A relation dispositions', () => {
  assert.equal(AUTHORITY_DERIVATION_RELATION_IDS.length, 66);
  assert.equal(new Set(AUTHORITY_DERIVATION_RELATION_IDS).size, 66);
  assert.equal(
    AUTHORITY_DERIVATION_RELATION_IDS.every(
      (id) => /^I06-G3-M\d{2}-(?:R\d{2}|I\d{2})$/u.test(id) && !id.includes('...'),
    ),
    true,
  );
  assert.equal(PENDING_CAUSAL_RELATION_IDS.size, 3);
  const requiredPhaseANodeProofs = new Set(
    PHASE_A_RELATION_OWNER_GROUPS.flatMap(({ nodeProofs }) => nodeProofs),
  );
  assert.equal(
    [...requiredPhaseANodeProofs].every((proof) => successfulNodePrerequisiteProofs.has(proof)),
    true,
  );
  assert.equal(
    [...successfulNodePrerequisiteProofs].every(
      (proof) =>
        requiredPhaseANodeProofs.has(proof) || proof === NODE_PREREQUISITE_PROOFS.runtime170,
    ),
    true,
  );

  const outputs = runDatabaseFreeRelationOwners();
  const rejectedEmissions = [];
  const incompleteNodeProofs = new Set(successfulNodePrerequisiteProofs);
  incompleteNodeProofs.delete(NODE_PREREQUISITE_PROOFS.m12M15SqlPreflight);
  assert.throws(
    () =>
      emitPhaseARelationDispositions(outputs, incompleteNodeProofs, (line) =>
        rejectedEmissions.push(line),
      ),
    /missing prerequisite proof:M12_M15_SQL_PREFLIGHT/u,
  );
  assert.deepEqual(rejectedEmissions, []);

  const emitted = emitPhaseARelationDispositions(
    outputs,
    successfulNodePrerequisiteProofs,
    // eslint-disable-next-line no-console -- machine-readable proof stream is the oracle output.
    (line) => console.log(line),
  );
  const joined = [...assertionIds(), ...emitted];
  assert.equal(joined.length, 233);
  assert.equal(new Set(joined).size, 233);
});

test('M22 preserves root JS bytes and uses only admitted Rust edges', () => {
  for (const path of ['package.json', 'pnpm-lock.yaml']) {
    assert.equal(read(path).compare(execFileSync('git', ['show', `HEAD:${path}`])), 0, path);
  }
  assert.doesNotMatch(text('package.json'), /@graphprotocol\/graph-cli/u);
  assert.match(text('crates/pc-provider-api/Cargo.toml'), /ciborium\.workspace = true/u);
  assert.match(text('crates/pc-provider-api/Cargo.toml'), /sha2\.workspace = true/u);
  assert.match(text('services/multi-rpc/Cargo.toml'), /features = \[[^\]]*"test-util"[^\]]*\]/u);
  assert.match(text('services/thegraph-adapter/Cargo.toml'), /serde_yaml_ng = "=0\.10\.0"/u);
  assert.match(
    text('services/thegraph-adapter/Cargo.toml'),
    /openpc-multi-rpc = \{ path = "\.\.\/multi-rpc" \}/u,
  );
});

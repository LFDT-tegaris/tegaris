import { expect, it } from 'vitest';
import { ciglActivationGuardsSql } from './activation-guards.mjs';
import { runtimeGenerationRetryGuardsSql } from '../runtime-generation-retry-guards.mjs';
import {
  assertNewCiglFunctionMigration,
  renderCiglSuccessorFunctions,
  renderCiglConfigurationTransitionFunctions,
  renderRuntimeRestoredRetryMigration,
} from './successor-function-migration.mjs';

it('isolates the restored retry correction from other guards and historical DDL', () => {
  const empty = '-- Custom SQL migration file, put your code below! --';
  const sql = renderRuntimeRestoredRetryMigration(empty, runtimeGenerationRetryGuardsSql);
  expect(
    [...sql.matchAll(/^CREATE OR REPLACE FUNCTION openpc\.([a-z_]+)/gmu)].map((m) => m[1]),
  ).toEqual(['guard_runtime_generation_retry']);
  expect(sql).not.toMatch(/^(?:INSERT|UPDATE|DELETE|ALTER|CREATE TRIGGER|DROP TRIGGER|DO)\b/gmu);
  expect(sql).not.toContain('SECURITY DEFINER');
  for (const custom of ['', empty + "\nUPDATE control.runtime_target SET state='ACTIVE';"])
    expect(() =>
      renderRuntimeRestoredRetryMigration(custom, runtimeGenerationRetryGuardsSql),
    ).toThrow();
  for (const source of [
    '',
    runtimeGenerationRetryGuardsSql + runtimeGenerationRetryGuardsSql,
    runtimeGenerationRetryGuardsSql.replace(
      'REVOKE ALL ON FUNCTION openpc.guard_runtime_generation_retry() FROM PUBLIC;',
      '',
    ),
  ])
    expect(() => renderRuntimeRestoredRetryMigration(empty, source)).toThrow();
});

it('emits the current invoker corrections without replaying registration or table effects', () => {
  const sql = renderCiglSuccessorFunctions(
    ciglActivationGuardsSql,
    runtimeGenerationRetryGuardsSql,
  );
  expect(
    [...sql.matchAll(/^CREATE OR REPLACE FUNCTION openpc\.([a-z_]+)/gmu)].map((value) => value[1]),
  ).toEqual([
    'guard_cigl_activation_selection',
    'runtime_generation_retry_failure_payload',
    'guard_runtime_generation_retry',
  ]);
  expect(sql).not.toMatch(/^(?:INSERT|UPDATE|DELETE|ALTER|CREATE TRIGGER|DROP TRIGGER|DO)\b/gmu);
  expect(sql).not.toContain('SECURITY DEFINER');
  expect(sql).toContain('openpc_control_runtime');
  for (const [activation, retry] of [
    ['', runtimeGenerationRetryGuardsSql],
    [ciglActivationGuardsSql + ciglActivationGuardsSql, runtimeGenerationRetryGuardsSql],
    [
      ciglActivationGuardsSql.replace(
        'END $$;\nDROP TRIGGER IF EXISTS cigl_activation_selection_guard',
        'DROP TRIGGER IF EXISTS cigl_activation_selection_guard',
      ),
      runtimeGenerationRetryGuardsSql,
    ],
    [
      ciglActivationGuardsSql.replace(
        'RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER',
        'RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER',
      ),
      runtimeGenerationRetryGuardsSql,
    ],
    [
      ciglActivationGuardsSql,
      runtimeGenerationRetryGuardsSql.replace('TO openpc_control_runtime;', 'TO PUBLIC;'),
    ],
  ] as const)
    expect(() => renderCiglSuccessorFunctions(activation, retry)).toThrow();
});

it('rejects applied, historical, nonempty and mismatched custom targets before generation writes', () => {
  const latest = '0001_cigl_successor.sql';
  const input = {
    latest,
    expected: latest,
    source: '-- Custom SQL migration file, put your code below! --',
    journal: { entries: [{ idx: 1, tag: '0001_cigl_successor' }] },
    applied: [{ path: 'control-api/0000_original.sql', sha256: 'a'.repeat(64) }],
  };
  expect(() => assertNewCiglFunctionMigration(input)).not.toThrow();
  for (const change of [
    { latest: '0000_original.sql' },
    { expected: '0000_original.sql' },
    { expected: '../0001_cigl_successor.sql' },
    { journal: { entries: [{ idx: 0, tag: '0001_cigl_successor' }] } },
    {
      applied: [
        ...input.applied,
        { path: '/original/control-api/0001_cigl_successor.sql', sha256: 'b'.repeat(64) },
      ],
    },
    { applied: [] },
    { source: input.source + '\nCREATE TABLE forbidden();' },
    { source: '-- OPENPC CONTROL-API SECURITY TAIL\n' },
  ])
    expect(() => assertNewCiglFunctionMigration({ ...input, ...change })).toThrow();
});

it('generates only the connected transition guards and preserves strict source ownership', () => {
  const sql = renderCiglConfigurationTransitionFunctions(ciglActivationGuardsSql);
  expect(
    [...sql.matchAll(/^CREATE OR REPLACE FUNCTION openpc\.([a-z_]+)/gmu)].map((match) => match[1]),
  ).toEqual([
    'cigl_configuration_transition_current',
    'guard_cigl_activation_selection',
    'require_cigl_activation_selection',
  ]);
  expect(sql).not.toMatch(/^(?:INSERT|UPDATE|DELETE|ALTER|CREATE TRIGGER|DROP TRIGGER|DO)\b/gmu);
  expect(sql).toContain("probe.state='OBSERVED'");
  expect(sql).toContain(
    "previous.cigl_profile_selection->'profiles'=p_generation.cigl_profile_selection->'profiles'",
  );
  expect(sql).toContain("candidate.candidate_document->'configurationTransition'");
  expect(sql).toContain('work.configuration_digest=NEW.cigl_profile_selection');
  for (const changed of [
    '',
    ciglActivationGuardsSql + ciglActivationGuardsSql,
    ciglActivationGuardsSql.replace(
      'RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER',
      'RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER',
    ),
    ciglActivationGuardsSql.replace(
      'GRANT EXECUTE ON FUNCTION openpc.cigl_configuration_transition_current(control.runtime_configuration_generation,text)\n TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;',
      'GRANT EXECUTE ON FUNCTION openpc.cigl_configuration_transition_current(control.runtime_configuration_generation,text) TO PUBLIC;',
    ),
  ])
    expect(() => renderCiglConfigurationTransitionFunctions(changed)).toThrow();
});

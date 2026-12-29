import { expect, it } from 'vitest';
import {
  renderIdentityEnvelopeIssuerReplacementGuardMigration,
  renderIdentityEnvelopeContinuationScopeMigration,
} from './identity-envelope-issuer-replacement-migration.mjs';
import { controlMigrationGenerationArguments } from './control-migration-generation.mjs';
it('selects only the fixed Drizzle custom mode and closed owning guard projection', () => {
  expect(controlMigrationGenerationArguments(['--issuer-replacement-only'])).toEqual([
    'generate',
    '--custom',
    '--name',
    'identity_envelope_issuer_replacement',
  ]);
  const sql = renderIdentityEnvelopeIssuerReplacementGuardMigration(
    '-- Custom SQL migration file, put your code below! --\n',
  );
  const created = [...sql.matchAll(/^CREATE OR REPLACE FUNCTION openpc\.([a-z_]+)/gmu)];
  expect(created).toHaveLength(12);
  expect(
    sql.match(/ALTER FUNCTION openpc\.[a-z_]+\([^;]*\) OWNER TO openpc_control_owner;/gu),
  ).toHaveLength(12);
  expect(sql).not.toMatch(/^\s*(?:INSERT INTO|DELETE FROM|CREATE TABLE|DROP TABLE)/gmu);
  // The existing issuer fence deliberately retains its exact epoch/session writes.
  expect(sql).toContain('OR NOT coalesce(');
  expect(sql).toContain("AND c.state='CONSUMED'");
  expect(sql).toContain('AND a.subject_digest=c.candidate_digest');
  expect(sql).toContain(
    'REVOKE ALL ON FUNCTION openpc.identity_envelope_recovery_pending_source_current',
  );
});
it.each([
  'select 1;',
  '-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT',
  'DROP TABLE control.principal;',
])('rejects historical/projected/nonempty migration input: %s', (scaffold) => {
  expect(() => renderIdentityEnvelopeIssuerReplacementGuardMigration(scaffold)).toThrow();
});
it.each([
  ['--issuer-replacement-only', 'extra'],
  ['--issuer-replacement-only', '../old.sql'],
])('rejects altered closed generation args %j', (...args) => {
  expect(() => controlMigrationGenerationArguments(args)).toThrow();
});

it('keeps V2 independent replacement out of ordinary V1 continuation discovery before source checks', () => {
  const sql = renderIdentityEnvelopeContinuationScopeMigration('-- new Drizzle scaffold\n');
  expect([...sql.matchAll(/^CREATE OR REPLACE FUNCTION /gmu)]).toHaveLength(1);
  expect(sql).toContain("AND enrollment.document->>'schemaVersion'='1'");
  expect(sql).toContain(
    "AND enrollment.document->>'purpose'='pc.installation.identity-envelope-repair-custody.v1'",
  );
  expect(sql.indexOf('LOOP')).toBeLessThan(
    sql.indexOf(
      'IF FOUND AND openpc.identity_envelope_recovery_source_current(source.enrollment_id)',
    ),
  );
  expect(sql).toContain('END LOOP;');
  expect(sql.slice(sql.indexOf('FOR source IN'), sql.indexOf('LOOP'))).not.toContain(
    'control.business_signing_key',
  );
  expect(sql).toContain('OWNER TO openpc_control_owner;');
  expect(sql).not.toMatch(/row_security=off|rolbypassrls|INSERT INTO|DELETE FROM/gu);
  expect(controlMigrationGenerationArguments(['--issuer-continuation-only'])).toEqual([
    'generate',
    '--custom',
    '--name',
    'identity_envelope_continuation_scope',
  ]);
  expect(() =>
    controlMigrationGenerationArguments(['--issuer-continuation-only', 'extra']),
  ).toThrow();
  expect(() => renderIdentityEnvelopeContinuationScopeMigration('select 1;')).toThrow();
});

it('keeps native source locks separate from ordinary issuer mutations and installation admission', () => {
  const sql = renderIdentityEnvelopeIssuerReplacementGuardMigration('-- new scaffold\n');
  const start = sql.indexOf(
    'CREATE OR REPLACE FUNCTION openpc.identity_envelope_recovery_installation_source_current',
  );
  const source = sql.slice(
    start,
    sql.indexOf(
      'CREATE OR REPLACE FUNCTION openpc.guard_identity_envelope_recovery_installation',
      start,
    ),
  );
  expect(source).toContain("current_user='openpc_control_owner'");
  expect(source).toContain("pg_has_role(session_user,'openpc_control_runtime','MEMBER')");
  expect(source).toContain('NOT rolsuper AND NOT rolbypassrls');
  expect(source).toContain('openpc.identity_envelope_recovery_pending_source_current');
  const fence = sql.slice(
    sql.indexOf('CREATE OR REPLACE FUNCTION openpc.fence_identity_envelope_recovery_issuer'),
  );
  expect(fence).toContain('RETURNS numeric LANGUAGE plpgsql VOLATILE SECURITY INVOKER');
  expect(fence).toContain(
    'openpc.identity_envelope_recovery_proofs_current(recovery,p_activation)',
  );
  expect(fence).toContain(
    "authority_epoch=(enrollment.document->>'issuerPrincipalEpoch')::numeric",
  );
  expect(fence).not.toContain('row_security=off');
});

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { migrationSources } from '../../../../tests/fixtures/installation/migration-sources.js';
import { expect, it } from 'vitest';
import { generateDrizzleJson } from 'drizzle-kit/api';
import * as schema from './schema/index.js';
import { renderInitialEnrollmentMigration } from './initial-enrollment-migration.mjs';
it('generates only the narrow first-enrollment policy and preserves every historical definition', async () => {
  const previous = JSON.parse(
    await readFile(join(migrationSources(), 'identity/meta/0218_snapshot.json'), 'utf8'),
  );
  const current = generateDrizzleJson(schema),
    before = structuredClone(previous);
  const rendered = await renderInitialEnrollmentMigration(previous, current);
  expect(previous).toEqual(before);
  expect(rendered.sql).toContain("'OIDC_CODE_PKCE_S256'");
  expect(rendered.sql).toContain("'ACT-IDENTITY_UPDATE_STEP_UP-V1'");
  expect(rendered.sql).toContain('openpc.initial_enrollment_session_id');
  expect(rendered.sql).toContain('openpc.initial_enrollment_principal_id');
  expect(rendered.sql).toContain("s.state='ACTIVE'");
  expect(rendered.sql).not.toMatch(/(?:DROP|ALTER|INSERT|UPDATE|DELETE|GRANT)\s/);
  expect(rendered.sql.match(/CREATE POLICY/g)).toHaveLength(1);
  await expect(renderInitialEnrollmentMigration(rendered.snapshot, current)).rejects.toThrow();
  const absent = structuredClone(current);
  delete absent.tables['control.authentication_occurrence']!.policies
    .authentication_occurrence_initial_enrollment_source;
  await expect(renderInitialEnrollmentMigration(previous, absent)).rejects.toThrow();
  const foreign = structuredClone(current);
  foreign.tables[
    'control.authentication_occurrence'
  ]!.policies.authentication_occurrence_initial_enrollment_source!.to = ['public'];
  await expect(renderInitialEnrollmentMigration(previous, foreign)).rejects.toThrow();
});

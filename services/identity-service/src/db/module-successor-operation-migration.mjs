import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';

/** Only widen the four closed owning constraints by the implemented operation. */
export async function projectModuleSuccessorOperation(name) {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  if (!/^[0-9]{4}_module_successor_operation\.sql$/u.test(name))
    throw new Error('Unexpected operation admission migration');
  const path = new URL(name, directory);
  const schema = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(schema);
  const statements = schema
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  const constraints = new Map([
    ['business_transition_profile', 'business_profile_catalog_ck'],
    ['idempotency_record', 'idempotency_catalog_operation_ck'],
    ['mutation_candidate', 'mutation_candidate_catalog_operation_ck'],
    ['mutation_evidence', 'mutation_evidence_catalog_operation_ck'],
  ]);
  if (
    statements.length !== constraints.size * 2 ||
    [...constraints].some(
      ([table, constraint]) =>
        statements.filter(
          (value) => value === `ALTER TABLE "control"."${table}" DROP CONSTRAINT "${constraint}";`,
        ).length !== 1 ||
        statements.filter(
          (value) =>
            value.startsWith(
              `ALTER TABLE "control"."${table}" ADD CONSTRAINT "${constraint}" CHECK (`,
            ) &&
            value.includes("'MOD-OP-UPGRADE'") &&
            value.endsWith(');'),
        ).length !== 1,
    )
  )
    throw new Error('Unexpected module successor constraint changes');
  if ((await readFile(path, 'utf8')) !== schema)
    throw new Error('Operation admission scaffold changed');
  await writeFile(
    path,
    `-- Generated from the exact module successor operation admission constraints.\nSET ROLE openpc_control_owner;\n${schema}\n`,
  );
}

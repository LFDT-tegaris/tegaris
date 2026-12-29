import { readFile, readdir, writeFile } from 'node:fs/promises';
import {
  assertUnprojectedControlMigration,
  selectNewControlMigration,
} from './control-migration-generation.mjs';
import { moduleSuccessorGuardSql } from '../../../module-registry/src/db/module-successor-guards.mjs';
import { businessReceiptGuardsSql } from './business-receipt-guards.mjs';
import { receiptSigningAttemptGuardsSql } from './receipt-signing-attempt-guards.mjs';
import { authoritySnapshotGuardsSql } from './authority-snapshot-guards.mjs';

/** Guard-only projection from current owning declarations. Do not regenerate
 * unrelated triggers, grant signer trust, or rewrite any historical migration. */
export async function projectModuleSuccessorReceipts(name, projection = 'receipts') {
  const directory = new URL('../../../../migrations/postgres/identity/', import.meta.url);
  selectNewControlMigration(
    ['--new-migration', name],
    (await readdir(directory)).filter((value) => value.endsWith('.sql')),
  );
  const expectedNames = {
    'inventory-bound': /^[0-9]{4}_module_successor_inventory_bound\.sql$/u,
    'receipts': /^[0-9]{4}_module_successor_receipts\.sql$/u,
    'signing-attempt': /^[0-9]{4}_module_successor_signing_attempt\.sql$/u,
    'authority-snapshot': /^[0-9]{4}_module_successor_authority_snapshot\.sql$/u,
  };
  const expectedName = expectedNames[projection];
  if (!expectedName) throw new Error('Unexpected module successor receipt projection');
  if (!expectedName.test(name)) throw new Error('Unexpected module successor receipt migration');
  const path = new URL(name, directory);
  const scaffold = await readFile(path, 'utf8');
  assertUnprojectedControlMigration(scaffold);
  if (!/^\s*(?:--[^\n]*(?:\n|$)\s*)*$/u.test(scaffold))
    throw new Error('Receipt admission requires an empty new custom migration');
  const names =
    projection === 'signing-attempt'
      ? ['guard_receipt_signing_attempt']
      : projection === 'inventory-bound'
        ? ['check_module_successor_state']
      : projection === 'authority-snapshot'
        ? ['guard_business_authority_snapshot']
        : [
            'guard_business_profile_admission',
            'check_governed_configuration_receipt',
            'check_module_admission_receipt',
            'guard_business_receipt',
            'guard_receipt_signing_attempt',
            'guard_business_authority_snapshot',
          ];
  const functions = names.map((functionName) => {
    const start = `CREATE OR REPLACE FUNCTION openpc.${functionName}(`;
    const source =
      functionName === 'check_module_successor_state'
        ? moduleSuccessorGuardSql
        : functionName === 'guard_receipt_signing_attempt'
        ? receiptSigningAttemptGuardsSql
        : functionName === 'guard_business_authority_snapshot'
          ? authoritySnapshotGuardsSql
          : businessReceiptGuardsSql;
    const parts = source.split(start);
    if (parts.length !== 2) throw new Error(`Ambiguous receipt declaration: ${functionName}`);
    const end = parts[1].indexOf('\nEND $$;');
    if (end < 0) throw new Error(`Incomplete receipt declaration: ${functionName}`);
    return start + parts[1].slice(0, end + '\nEND $$;'.length);
  });
  if ((await readFile(path, 'utf8')) !== scaffold) throw new Error('Custom migration changed');
  await writeFile(
    path,
    `-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
-- Bounded module successor receipt/profile admission; no signing trust is provisioned.
SET ROLE openpc_control_owner;
${functions.join('\n')}
`,
  );
}

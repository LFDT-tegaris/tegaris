import { test } from 'vitest';
import assert from 'node:assert/strict';
import { discoveryGuardsSql } from './discovery-guards.mjs';
const sql = discoveryGuardsSql.slice(
  discoveryGuardsSql.indexOf(
    'CREATE OR REPLACE FUNCTION openpc.runtime_discovery_credential_predecessor',
  ),
);
const ordinary = sql.slice(
  sql.indexOf('-- Ordinary governed ROTATE'),
  sql.indexOf('FOR predecessor_identity IN SELECT jsonb_build_object'),
);
test('ordinary succession retains live locked authority and exact original custody', () => {
  assert.ok(
    sql.indexOf('openpc.lock_runtime_discovery_authority') <
      sql.indexOf('-- Ordinary governed ROTATE'),
  );
  for (const predicate of [
    'predecessor.credential_id=current_credential.rotated_from_credential_id',
    "authority.principal_epoch=(head->>'principal_epoch')::numeric",
    "original.binding->'source'=runtime_discovery_credential_predecessor.source",
    'sha256(delivery.signed_delivery)',
    'sha256(ack.signed_acknowledgement)',
    "ack.claims->'target'=original.binding->'target'",
  ])
    assert.ok(ordinary.includes(predicate), predicate);
});
test('ordinary succession consumes the shared committed rotation oracle, including independent signed approval', () => {
  for (const predicate of [
    "candidate.catalog_operation_id='ID-OP-WORKLOAD-ROTATE'",
    "candidate.state='CONSUMED'",
    "approval.state='APPROVED'",
    'decision.approver_principal_id<>approval.maker_principal_id',
    'evidence.webauthn_assertion_binding_digest IS NOT NULL',
    "committed.terminal_state='COMMITTED'",
    'event.cose_sign1=evidence.cose_sign1',
    "predecessor.state='REVOKED'",
    "successor.state='ACTIVE'",
    'successor.valid_until>clock_timestamp()',
  ])
    assert.ok(ordinary.includes(predicate), predicate);
});
test('recovery chain and fail-closed cardinality remain; no rights or expiry are written', () => {
  assert.ok(sql.includes("recovery.state='COMPLETED'"));
  assert.ok(sql.includes('TARGET-DISPOSITION-CREDENTIAL-SUCCESSOR'));
  assert.ok(ordinary.includes('IF matches<>0 THEN RAISE EXCEPTION'));
  assert.doesNotMatch(ordinary, /\b(?:INSERT|UPDATE|DELETE|GRANT)\s/iu);
  assert.ok(sql.includes('SET row_security=on'));
});

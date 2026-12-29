import { evidenceHoldSelectorsSql } from '../../evidence/hold-selectors.mjs';
import { fleetDeliveryGuardsSql } from '../../fact-consumers/fleet-delivery-guards.mjs';
import { ptvSourceReadGuardsSql } from './source-read-guards.mjs';

/** Only the existing five class checks and consuming selector/delivery owners.
 * Full unrelated schema drift is not an authorization for new DDL. */
export function ptvFactDeliveryMigration(base, marker) {
  const constraints = new Map([
    ['evidence_fact_admission_inbox', 'fact_admission_inbox_type_ck'],
    ['evidence_fact_admission_cursor', 'fact_admission_cursor_type_ck'],
    ['fleet_fact_admission_inbox', 'fleet_fact_inbox_type_ck'],
    ['fleet_fact_admission_cursor', 'fleet_fact_cursor_type_ck'],
    ['fleet_fact_delivery', 'fleet_delivery_identity_ck'],
  ]);
  const statements = base
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  const found = new Set();
  if (statements.length !== 10) throw new Error('Unexpected PTV delivery migration size');
  for (const statement of statements) {
    const match = statement.match(
      /^ALTER TABLE "control"\."([a-z_]+)" (DROP|ADD) CONSTRAINT "([a-z_]+)"/u,
    );
    if (!match || constraints.get(match[1]) !== match[3])
      throw new Error('Unexpected PTV delivery schema change');
    const operation = `${match[1]}:${match[2]}`;
    if (
      found.has(operation) ||
      (match[2] === 'ADD' && !statement.includes("'TRANSACTION_VISIBILITY'"))
    )
      throw new Error('Incomplete PTV delivery class projection');
    found.add(operation);
  }
  return `${marker}\nSET ROLE openpc_control_owner;\n${base}\n${evidenceHoldSelectorsSql}\n${fleetDeliveryGuardsSql}\n${ptvSourceReadGuardsSql}`;
}

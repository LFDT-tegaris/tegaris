import assert from 'node:assert/strict';
import { deploymentIntentGuardsSql } from './intent-guards.mjs';
import { deploymentHandoffGuardsSql } from './handoff-guards.mjs';
import { deploymentReservationGuardsSql } from './reservation-guards.mjs';
import { deploymentNoStartGuardsSql } from './no-start-guards.mjs';
import { deploymentAssociationGuardsSql } from '../../../../participant-service/src/domain/deployment-association-guards.mjs';

function owningFunction(name) {
  return extractFunction(deploymentAssociationGuardsSql, name);
}
function extractFunction(source, name) {
  const prefix = `CREATE OR REPLACE FUNCTION openpc.${name}(`;
  assert.equal(source.split(prefix).length, 2, 'unique owning function');
  const start = source.indexOf(prefix),
    end = source.indexOf('\nEND $$;', start);
  assert.ok(end > start, 'complete owning function');
  return source.slice(start, end + 8);
}

/** Closed mode for a NEW Drizzle-generated deployment table only. It cannot
 * replay old data transitions or append the entire shared security tail. */
export function renderDeploymentBaseMigration(ddl) {
  const statements = ddl
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  assert.ok(statements.length >= 3 && statements.length <= 12, 'bounded generated DDL');
  assert.equal(
    statements.filter((value) =>
      value.startsWith('CREATE TABLE "control"."deployment_handoff_envelope" ('),
    ).length,
    1,
  );
  for (const statement of statements) {
    assert.ok(
      statement.startsWith('CREATE TABLE "control"."deployment_handoff_envelope" (') ||
        statement.startsWith('ALTER TABLE "control"."deployment_handoff_envelope" ') ||
        /^CREATE POLICY "deployment_handoff_(?:scope|read_scope)" ON "control"\."deployment_handoff_envelope" /u.test(
          statement,
        ),
      'foreign deployment DDL',
    );
    assert.ok(
      !/\b(?:DROP|TRUNCATE|DELETE|INSERT|UPDATE)\b/u.test(
        statement.replace(/ON DELETE (?:restrict|no action)|ON UPDATE no action/giu, ''),
      ),
      'destructive deployment DDL',
    );
  }
  return `${ddl.trimEnd()}\n-- OPENPC DEPLOYMENT BASE SECURITY TAIL\nALTER TABLE control.deployment_handoff_envelope ENABLE ROW LEVEL SECURITY;\nALTER TABLE control.deployment_handoff_envelope FORCE ROW LEVEL SECURITY;\n${deploymentHandoffGuardsSql}\n${deploymentNoStartGuardsSql}\n${owningFunction('deployment_constructor_result_valid')}\nALTER FUNCTION openpc.deployment_constructor_result_valid(jsonb) OWNER TO openpc_control_owner;\nREVOKE ALL ON FUNCTION openpc.deployment_constructor_result_valid(jsonb) FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION openpc.deployment_constructor_result_valid(jsonb) TO openpc_control_worker;\n${owningFunction('guard_deployment_result')}\nREVOKE ALL ON FUNCTION openpc.guard_deployment_result() FROM PUBLIC;\n`;
}

export function assertDeploymentMigrationPredecessor({ journal, history, expected }) {
  assert.match(
    expected,
    /^[0-9]{4}_deployment_(?:base_custody|qa_lifetimes|handoff_claims_v1|factory_constructor_v2|no_start_closure_v1|no_start_handoff_identity_v1)\.sql$/u,
  );
  assert.equal(`${journal.entries.at(-1)?.tag}.sql`, expected);
  const prefix = journal.entries.slice(0, -1);
  assert.equal(
    new Set(history.map((row) => row.path)).size,
    history.length,
    'duplicate applied path',
  );
  for (const [index, entry] of prefix.entries()) {
    assert.equal(entry.idx, index, 'journal ordering');
    assert.equal(
      history.filter((row) => row.path === `/migrations/postgres/control-api/${entry.tag}.sql`)
        .length,
      1,
      'unapplied predecessor',
    );
  }
  assert.equal(journal.entries.at(-1)?.idx, prefix.length);
  assert.ok(!history.some((row) => row.path.endsWith('/' + expected)), 'already applied');
}

/** The exact Drizzle constraint transition plus its existing provenance owner.
 * No business rows, registration, grants, trigger replacement or historical DDL. */
export function renderDeploymentLifetimeMigration(ddl) {
  const statements = ddl
    .split('--> statement-breakpoint')
    .map((s) => s.trim())
    .filter(Boolean);
  assert.equal(statements.length, 2);
  assert.equal(
    statements[0],
    'ALTER TABLE "control"."deployment_intent" DROP CONSTRAINT "deployment_intent_expiry_ck";',
  );
  assert.match(
    statements[1],
    /^ALTER TABLE "control"\."deployment_intent" ADD CONSTRAINT "deployment_intent_expiry_ck" CHECK \(.*\);$/su,
  );
  assert.ok(statements[1].includes("interval '50 minutes'"));
  assert.ok(!/\b(?:SELECT|INSERT|UPDATE|DELETE|GRANT|REVOKE|DROP|CREATE)\b/iu.test(statements[1]));
  const prefix = 'CREATE OR REPLACE FUNCTION openpc.require_deployment_intent_provenance()';
  assert.equal(deploymentIntentGuardsSql.split(prefix).length, 2);
  const start = deploymentIntentGuardsSql.indexOf(prefix),
    end = deploymentIntentGuardsSql.indexOf('\nEND $$;', start);
  assert.ok(end > start);
  const body = deploymentIntentGuardsSql.slice(start, end + 8);
  assert.ok(body.includes('SECURITY INVOKER'));
  return ddl.trimEnd() + '\n' + body + '\n';
}

/** Function-only forward correction. The empty Drizzle custom migration is
 * consumed once; historical tables, journals and signed V1 objects are untouched. */
export function renderDeploymentHandoffV1Migration(ddl) {
  assert.match(ddl.trim(), /^(?:-- Custom SQL migration file, put your code below! --)?$/u);
  const prefix = 'CREATE OR REPLACE FUNCTION openpc.deployment_handoff_claims_v1_json(',
    guard = 'CREATE OR REPLACE FUNCTION openpc.guard_deployment_handoff_envelope()',
    end = 'REVOKE ALL ON FUNCTION openpc.guard_deployment_handoff_envelope() FROM PUBLIC;';
  assert.equal(deploymentHandoffGuardsSql.split(prefix).length, 2);
  assert.equal(deploymentHandoffGuardsSql.split(guard).length, 2);
  assert.equal(deploymentHandoffGuardsSql.split(end).length, 2);
  return (
    deploymentHandoffGuardsSql.slice(
      deploymentHandoffGuardsSql.indexOf(prefix),
      deploymentHandoffGuardsSql.indexOf(end),
    ) + '\n'
  );
}

/** Closed function-only transition from the owning structural evidence guard.
 * No data change, trigger replacement or authority/bootstrap input. */
export function renderDeploymentFactoryConstructorMigration(ddl) {
  assert.match(ddl.trim(), /^(?:-- Custom SQL migration file, put your code below! --)?$/u);
  const body = owningFunction('deployment_constructor_result_valid');
  assert.ok(body.includes('PC-CONSTRUCTOR-CIGL-EXPECTATION-1'));
  assert.ok(body.includes('PC-CONSTRUCTOR-CIGL-EXPECTATION-2'));
  assert.ok(body.includes('PC-CONSTRUCTOR-CIGL-INSPECTION-2'));
  return `${body}\nALTER FUNCTION openpc.deployment_constructor_result_valid(jsonb) OWNER TO openpc_control_owner;\nREVOKE ALL ON FUNCTION openpc.deployment_constructor_result_valid(jsonb) FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION openpc.deployment_constructor_result_valid(jsonb) TO openpc_control_worker;\n`;
}

/** Function-only correction of signed handoff identity. No retained bytes,
 * result, reservation, ownership or privileges are rewritten. */
export function renderDeploymentNoStartIdentityMigration(ddl) {
  assert.match(ddl.trim(), /^(?:-- Custom SQL migration file, put your code below! --)?$/u);
  const body = extractFunction(deploymentNoStartGuardsSql, 'validate_deployment_no_start');
  assert.ok(body.includes('deployment_handoff_claims_v1_json'));
  assert.ok(body.includes("original.envelope_digest IS DISTINCT FROM 'sha256:'"));
  return `${body}\nALTER FUNCTION openpc.validate_deployment_no_start(control.deployment_result) OWNER TO openpc_control_owner;\nREVOKE ALL ON FUNCTION openpc.validate_deployment_no_start(control.deployment_result) FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION openpc.validate_deployment_no_start(control.deployment_result) TO openpc_control_worker;\n`;
}

/** Closed Drizzle transition for native no-start settlement only. Historical
 * migrations and business rows are never replayed by the function tail. */
export function renderDeploymentNoStartMigration(ddl) {
  const statements = ddl
    .split('--> statement-breakpoint')
    .map((s) => s.trim())
    .filter(Boolean);
  assert.equal(statements.length, 9, 'exact no-start schema transition');
  const indices = [
    'deployment_address_held_uq',
    'deployment_sender_nonce_held_uq',
    'deployment_native_value_held_uq',
  ];
  for (const name of indices) {
    assert.equal(statements.filter((s) => s === `DROP INDEX "control"."${name}";`).length, 1);
    const found = statements.filter((s) =>
      s.startsWith(`CREATE UNIQUE INDEX "${name}" ON "control"."deployment_address_reservation" `),
    );
    assert.equal(found.length, 1);
    assert.ok(found[0].includes("'CLOSED_NO_START'"));
    assert.ok(!/\b(?:SELECT|INSERT|UPDATE|DELETE|GRANT|REVOKE|DROP)\b/u.test(found[0]));
  }
  assert.equal(
    statements.filter(
      (s) =>
        s ===
        'ALTER TABLE "control"."deployment_address_reservation" DROP CONSTRAINT "deployment_address_state_ck";',
    ).length,
    1,
  );
  const constraint = statements.filter((s) =>
    s.startsWith(
      'ALTER TABLE "control"."deployment_address_reservation" ADD CONSTRAINT "deployment_address_state_ck" CHECK ',
    ),
  );
  assert.equal(constraint.length, 1);
  assert.ok(constraint[0].includes("'CLOSED_NO_START'"));
  assert.ok(!/\b(?:SELECT|INSERT|UPDATE|DELETE|GRANT|REVOKE|DROP)\b/u.test(constraint[0]));
  const policy = statements.filter((s) =>
    s.startsWith(
      'CREATE POLICY "deployment_handoff_read_scope" ON "control"."deployment_handoff_envelope" ',
    ),
  );
  assert.equal(policy.length, 1);
  assert.ok(policy[0].includes('FOR SELECT'));
  assert.ok(policy[0].includes('matches_privacy'));
  assert.ok(policy[0].includes('ACT-OPERATIONS_READ_OPERATION-V1'));
  return (
    ddl.trimEnd() +
    '\n' +
    deploymentNoStartGuardsSql +
    '\n' +
    [
      'guard_deployment_sender_custody',
      'guard_deployment_address_reservation',
      'sync_deployment_address_claims',
    ]
      .map(
        (name) =>
          extractFunction(deploymentReservationGuardsSql, name) +
          `\nREVOKE ALL ON FUNCTION openpc.${name}() FROM PUBLIC;`,
      )
      .join('\n') +
    '\n' +
    ['guard_deployment_result', 'project_deployment_association']
      .map(
        (name) => owningFunction(name) + `\nREVOKE ALL ON FUNCTION openpc.${name}() FROM PUBLIC;`,
      )
      .join('\n') +
    '\nGRANT SELECT ON control.deployment_handoff_envelope TO openpc_control_runtime,openpc_control_reader;\n'
  );
}

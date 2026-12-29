import { expect, it } from 'vitest';
import {
  renderDeploymentBaseMigration,
  renderDeploymentFactoryConstructorMigration,
  renderDeploymentLifetimeMigration,
  renderDeploymentHandoffV1Migration,
  renderDeploymentNoStartMigration,
  renderDeploymentNoStartIdentityMigration,
  assertDeploymentMigrationPredecessor,
} from './base-migration.mjs';

it('corrects only canonical handoff identity without rewriting original bytes or outcomes', () => {
  const sql = renderDeploymentNoStartIdentityMigration(
    '-- Custom SQL migration file, put your code below! --',
  );
  expect(sql).toContain('deployment_handoff_claims_v1_json');
  expect(sql).toContain("original.envelope_digest IS DISTINCT FROM 'sha256:'");
  expect(sql).toContain('OWNER TO openpc_control_owner');
  expect(sql).not.toContain('CREATE TABLE');
  expect(sql).not.toContain('CREATE TRIGGER');
  expect(sql).not.toContain('UPDATE control.');
  expect(sql).not.toContain('INSERT INTO');
  for (const input of ['SELECT 1;', 'UPDATE control.deployment_result SET signed_bytes=null;']) {
    expect(() => renderDeploymentNoStartIdentityMigration(input)).toThrow();
  }
});

it('closes only the owning no-start schema transition and never rewrites historical business rows', () => {
  const names = [
    'deployment_address_held_uq',
    'deployment_sender_nonce_held_uq',
    'deployment_native_value_held_uq',
  ];
  const source = [
    'ALTER TABLE "control"."deployment_address_reservation" DROP CONSTRAINT "deployment_address_state_ck";',
    ...names.map((name) => `DROP INDEX "control"."${name}";`),
    ...names.map(
      (name) =>
        `CREATE UNIQUE INDEX "${name}" ON "control"."deployment_address_reservation" USING btree ("chain_id") WHERE state not in ('EXPIRED','CLOSED_NO_START');`,
    ),
    `ALTER TABLE "control"."deployment_address_reservation" ADD CONSTRAINT "deployment_address_state_ck" CHECK (state in ('RESERVED','HANDOFF','EXPIRED','CLOSED_NO_START'));`,
    `CREATE POLICY "deployment_handoff_read_scope" ON "control"."deployment_handoff_envelope" AS PERMISSIVE FOR SELECT TO "openpc_control_reader", "openpc_control_runtime" USING (openpc.matches_privacy(privacy_domain_id) and openpc.current_action_intent_id()='ACT-OPERATIONS_READ_OPERATION-V1');`,
  ].join('--> statement-breakpoint\n');
  const output = renderDeploymentNoStartMigration(source);
  expect(output).toContain('openpc.validate_deployment_no_start');
  expect(output).toContain("OLD.state='HANDOFF' AND NEW.state='CLOSED_NO_START'");
  expect(output).not.toContain('UPDATE control.deployment_address_reservation reservation SET');
  expect(output).not.toContain('DROP TRIGGER');
  for (const bad of [
    source + '--> statement-breakpoint\nDELETE FROM control.assignment;',
    source.replaceAll('CLOSED_NO_START', 'EXPIRED'),
    source.replaceAll('deployment_sender_nonce_held_uq', 'foreign_index'),
    source.replace('USING btree ("chain_id")', 'USING btree ((SELECT 1))'),
  ])
    expect(() => renderDeploymentNoStartMigration(bad)).toThrow();
});
const ddl = `CREATE TABLE "control"."deployment_handoff_envelope" ("attempt_id" uuid PRIMARY KEY NOT NULL);--> statement-breakpoint
ALTER TABLE "control"."deployment_handoff_envelope" ADD CONSTRAINT "parent" FOREIGN KEY ("attempt_id") REFERENCES "control"."deployment_address_reservation"("attempt_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
CREATE POLICY "deployment_handoff_scope" ON "control"."deployment_handoff_envelope" AS PERMISSIVE FOR ALL TO "openpc_control_worker" USING (true);`;
it('generates only the new custody shape, atomic fence and V1/V2 result functions', () => {
  const sql = renderDeploymentBaseMigration(ddl);
  expect(sql).toContain('DEFERRABLE INITIALLY DEFERRED');
  expect(sql).toContain('openpc:deployment-journal-projection:v2');
  expect(sql).not.toContain('UPDATE control.deployment_address_reservation reservation SET');
  for (const bad of [
    ddl + '--> statement-breakpoint\nDROP TABLE control.participant;',
    ddl.replaceAll('deployment_handoff_envelope', 'other'),
    ddl +
      '--> statement-breakpoint\nALTER TABLE "control"."deployment_result" ENABLE ROW LEVEL SECURITY;',
  ])
    expect(() => renderDeploymentBaseMigration(bad)).toThrow();
});
it('authenticates every ordered predecessor without excluding preserved extra historical paths', () => {
  const value = {
    journal: {
      entries: [
        { idx: 0, tag: '0000_original' },
        { idx: 1, tag: '0001_deployment_base_custody' },
      ],
    },
    history: [
      { path: '/migrations/postgres/control-api/0000_original.sql' },
      { path: '/migrations/postgres/control-api/0000_preserved_donor.sql' },
    ],
    expected: '0001_deployment_base_custody.sql',
  };
  expect(() => assertDeploymentMigrationPredecessor(value)).not.toThrow();
  for (const changed of [
    { ...value, history: [] },
    {
      ...value,
      history: [...value.history, { path: '/migrations/postgres/control-api/' + value.expected }],
    },
    {
      ...value,
      journal: {
        entries: [
          { idx: 2, tag: '0000_original' },
          { idx: 1, tag: '0001_deployment_base_custody' },
        ],
      },
    },
  ])
    expect(() => assertDeploymentMigrationPredecessor(changed)).toThrow();
});

it('renders only the generated deployment expiry constraint and exact QA provenance owner', () => {
  const ddl = `ALTER TABLE "control"."deployment_intent" DROP CONSTRAINT "deployment_intent_expiry_ck";--> statement-breakpoint
ALTER TABLE "control"."deployment_intent" ADD CONSTRAINT "deployment_intent_expiry_ck" CHECK (expires_at<=created_at+interval '50 minutes');`;
  const output = renderDeploymentLifetimeMigration(ddl);
  expect(output).toContain("qa_session.duration_profile='LOCAL_QA_10X'");
  expect(output).toContain('qa_session.absolute_expires_at>=NEW.expires_at');
  expect(output).not.toContain('INSERT INTO');
  for (const foreign of [
    ddl.replaceAll('deployment_intent', 'other'),
    ddl + '--> statement-breakpoint\nDROP TABLE control.participant;',
    ddl.replace("interval '50 minutes'", "interval '500 minutes'"),
    ddl.replace('CHECK (', 'CHECK ((SELECT true) OR '),
  ])
    expect(() => renderDeploymentLifetimeMigration(foreign)).toThrow();
});

it('generates only the V1 claims preimage helper and existing handoff fence', () => {
  const sql = renderDeploymentHandoffV1Migration(
    '-- Custom SQL migration file, put your code below! --',
  );
  expect(sql).toContain('deployment_handoff_claims_v1_json');
  expect(sql).toContain('deployment_handoff:claims_v1_preimage');
  expect(sql).toContain(
    "claims->>'authorization_evidence_digest' IS DISTINCT FROM encode(evidence.evidence_digest,'hex')",
  );
  expect(sql).toContain('NEW.body_source_digest IS DISTINCT FROM');
  expect(sql).not.toContain('CREATE TRIGGER');
  expect(sql).not.toContain('CREATE TABLE');
  for (const bad of [
    "UPDATE control.assignment SET state='ACTIVE';",
    'DROP FUNCTION openpc.guard_deployment_handoff_envelope();',
    'SELECT 1;',
  ])
    expect(() => renderDeploymentHandoffV1Migration(bad)).toThrow();
});

it('generates only the generic versioned factory constructor guard and preserves its owner and ACL', () => {
  const sql = renderDeploymentFactoryConstructorMigration(
    '-- Custom SQL migration file, put your code below! --',
  );
  expect(sql).toContain('PC-CONSTRUCTOR-CIGL-EXPECTATION-1');
  expect(sql).toContain('PC-CONSTRUCTOR-CIGL-EXPECTATION-2');
  expect(sql).toContain('PC-CONSTRUCTOR-CIGL-INSPECTION-2');
  expect(sql).toContain("'Create','Create2'");
  expect(sql).toContain('OWNER TO openpc_control_owner');
  expect(sql).toContain('TO openpc_control_worker');
  for (const forbidden of [
    'CREATE TABLE',
    'CREATE TRIGGER',
    'INSERT INTO',
    'UPDATE control.',
    'DELETE FROM',
    'CREATE3',
  ])
    expect(sql).not.toContain(forbidden);
  expect(() =>
    renderDeploymentFactoryConstructorMigration('DROP TABLE control.participant;'),
  ).toThrow();
});

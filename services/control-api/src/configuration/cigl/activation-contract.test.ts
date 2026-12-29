import { expect, it } from 'vitest';
import { activateCiglProfilesSchema } from './activation-contract.js';

const ref = (suffix: string) => `urn:openpc:resource:019963de-8824-7000-8000-${suffix}`;
const digest = `sha256:${'ab'.repeat(32)}`;
const selection = {
  profileId: ref('000000000001'),
  profileRevision: '1',
  profileDigest: digest,
  compilationArtifactDigest: digest,
  grantSourcesDigest: digest,
};
const command = {
  actionIntentId: 'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1',
  actionIntentDigest: digest,
  reason: 'Publish the reviewed profiles with their current source pins.',
  targetRef: ref('000000000003'),
  expectedRevision: '3',
  expectedGenerationDigest: digest,
  participantEpoch: '1',
  profiles: [selection, { ...selection, profileId: ref('000000000002') }],
};

it('requires an exact bounded and ordered profile selection for target activation', () => {
  expect(activateCiglProfilesSchema.safeParse(command).success).toBe(true);
  for (const profiles of [
    [],
    [...command.profiles].reverse(),
    [selection, selection],
    Array.from({ length: 65 }, (_, index) => ({
      ...selection,
      profileId: ref(String(index + 1).padStart(12, '0')),
    })),
  ])
    expect(activateCiglProfilesSchema.safeParse({ ...command, profiles }).success).toBe(false);
  for (const field of ['targetRef', 'expectedGenerationDigest', 'participantEpoch'])
    expect(activateCiglProfilesSchema.safeParse({ ...command, [field]: undefined }).success).toBe(
      false,
    );
  for (const field of Object.keys(selection))
    expect(
      activateCiglProfilesSchema.safeParse({
        ...command,
        profiles: [{ ...selection, [field]: undefined }],
      }).success,
    ).toBe(false);
});

it('does not accept caller artifacts, readiness, source grants or authority', () => {
  for (const field of [
    'replacementDigest',
    'ready',
    'active',
    'profileCbor',
    'signedReceipt',
    'grants',
    'verificationKey',
    'participantId',
  ]) {
    expect(activateCiglProfilesSchema.safeParse({ ...command, [field]: true }).success).toBe(false);
    expect(
      activateCiglProfilesSchema.safeParse({
        ...command,
        profiles: [{ ...selection, [field]: true }],
      }).success,
    ).toBe(false);
  }
  for (const change of [
    { participantEpoch: '0' },
    { participantEpoch: '01' },
    { participantEpoch: '9223372036854775808' },
    { expectedRevision: '0' },
    { targetRef: command.targetRef.replace(':resource:', ':workload:') },
    { expectedGenerationDigest: '0x1234' },
  ])
    expect(activateCiglProfilesSchema.safeParse({ ...command, ...change }).success).toBe(false);
  for (const change of [
    { profileRevision: '0' },
    { profileRevision: '01' },
    { profileRevision: '9223372036854775808' },
    { profileId: selection.profileId.replace(':resource:', ':workload:') },
    { grantSourcesDigest: '0x1234' },
  ])
    expect(
      activateCiglProfilesSchema.safeParse({ ...command, profiles: [{ ...selection, ...change }] })
        .success,
    ).toBe(false);
});

it('binds policy renewal to an exact occurrence revision and generation, without caller readiness', () => {
  const policyRenewal = {
    activationOccurrenceRef: ref('000000000004'),
    expectedRevision: '1',
    policyGenerationDigest: digest,
  };
  expect(activateCiglProfilesSchema.parse({ ...command, policyRenewal }).policyRenewal).toEqual(
    policyRenewal,
  );
  for (const change of [
    { activationOccurrenceRef: undefined },
    { expectedRevision: undefined },
    { policyGenerationDigest: undefined },
    { expectedRevision: '0' },
    { expectedRevision: '9223372036854775808' },
    { policyGenerationDigest: '0x1234' },
    { activationOccurrenceRef: command.targetRef.replace(':resource:', ':participant:') },
    { ready: true },
    { approved: true },
    { expiresAt: '2099-01-01T00:00:00Z' },
  ])
    expect(
      activateCiglProfilesSchema.safeParse({
        ...command,
        policyRenewal: { ...policyRenewal, ...change },
      }).success,
    ).toBe(false);
});

it('derives failed successor policy from one completed installed activation without accepting a desired policy pin', async () => {
  const { ciglPublicationInstalledPolicyDigest } =
    await import('./publication-target-predicate.js');
  const { ciglActivationGuardsSql } = await import('./activation-guards.mjs');
  const sql = ciglPublicationInstalledPolicyDigest('target');
  expect(sql).toContain("case when target.state='FAILED'");
  expect(sql).toContain('case when count(*)=1 then min(active.policy_generation_digest) end');
  for (const fence of [
    'active.generation_digest=installed.generation_digest',
    'original.operation_id=installed.operation_id',
    'original.execution_attempt_id=installed.execution_attempt_id',
    'original.runtime_configuration_generation_id=installed.runtime_configuration_generation_id',
    'original.runtime_target_id=installed.runtime_target_id',
    'original.xds_version_digest=installed.xds_version_digest',
    'original.result_receipt_digest=installed.activation_receipt_digest',
    'installed.participant_id=target.participant_id',
    'installed.privacy_domain_id=target.privacy_domain_id',
    'installed.capsule_digest=target.active_generation_digest',
    "active.state='ACTIVE'",
    "original.work_kind='RUNTIME_ACTIVATION'",
    "original.state='COMPLETED'",
    'original.execution_started_at is not null',
    'original.execution_attempt_id is not null',
  ])
    expect(sql).toContain(fence);
  expect(sql).toContain('else target.policy_generation_digest end');
  expect(sql).not.toMatch(/\b(?:INSERT|UPDATE|DELETE|GRANT|REVOKE)\b/u);
  expect(ciglActivationGuardsSql).toContain(
    ciglPublicationInstalledPolicyDigest('installed_target'),
  );
  expect(ciglActivationGuardsSql).toContain('installed_target.participant_id=NEW.participant_id');
  expect(ciglActivationGuardsSql).toContain(
    'installed_target.privacy_domain_id=NEW.privacy_domain_id',
  );
  for (const alias of [
    '',
    'target; select 1',
    'target.policy_generation_digest',
    'NEW',
    'foreign target',
  ])
    expect(() => ciglPublicationInstalledPolicyDigest(alias)).toThrow();
});

it('returns source pins only for exactly one authenticated publication target and keeps grants scoped', async () => {
  const { readPublicationSources } = await import('./publication-sources.js');
  const { ciglPublicationInstalledPolicyDigest } =
    await import('./publication-target-predicate.js');
  const target = {
    target_id: 'target',
    target_revision: '52',
    capsule_digest: digest,
    participant_epoch: '1',
  };
  const grant = { grantId: 'grant', revision: '1', digest: 'ab'.repeat(32) };
  const calls: { sql: string; parameters: unknown }[] = [];
  const client = {
    query: async (sql: string, parameters: unknown) => {
      calls.push({ sql, parameters });
      return calls.length === 1 ? { rowCount: 1, rows: [target] } : { rows: [{ source: grant }] };
    },
  } as unknown as import('pg').PoolClient;
  expect(await readPublicationSources(client, 'profile', '1', 'participant', 'privacy')).toEqual({
    target,
    grants: [grant],
  });
  expect(calls).toHaveLength(2);
  expect(calls[0]!.sql).toContain(ciglPublicationInstalledPolicyDigest('target'));
  expect(calls[0]!.sql).toContain('openpc.cigl_profile_has_installed_lineage');
  expect(calls[1]!.sql).toContain('grant_row.participant_id=$3 and grant_row.privacy_domain_id=$4');
  for (const call of calls)
    expect(call.parameters).toEqual(['profile', '1', 'participant', 'privacy']);
  for (const rowCount of [0, 2]) {
    let count = 0;
    const unavailable = {
      query: async () => {
        count++;
        return { rowCount, rows: rowCount ? [target, target] : [] };
      },
    } as unknown as import('pg').PoolClient;
    if (rowCount === 0)
      expect(
        await readPublicationSources(unavailable, 'profile', '1', 'participant', 'privacy'),
      ).toBeNull();
    else
      await expect(
        readPublicationSources(unavailable, 'profile', '1', 'participant', 'privacy'),
      ).rejects.toThrow();
    expect(count).toBe(1);
  }
});

it('plain serving renewal pins the installed policy while a policy renewal retains the approved desired policy', async () => {
  const { ciglActivationGuardsSql } = await import('./activation-guards.mjs');
  const { ciglPublicationInstalledPolicyDigest } =
    await import('./publication-target-predicate.js');
  const plain = ciglActivationGuardsSql.slice(
    ciglActivationGuardsSql.indexOf(
      ' ELSE\n  IF NOT EXISTS(SELECT 1 FROM control.runtime_target installed_target',
    ),
    ciglActivationGuardsSql.indexOf(' FOR item IN SELECT value'),
  );
  expect(plain).toContain(ciglPublicationInstalledPolicyDigest('installed_target'));
  expect(plain).toContain('installed_target.active_generation_digest=NEW.predecessor_digest');
  expect(plain).toContain('installed_target.participant_id=NEW.participant_id');
  expect(plain).toContain('installed_target.privacy_domain_id=NEW.privacy_domain_id');
  expect(plain).toContain('=NEW.policy_generation_digest');
  expect(ciglActivationGuardsSql).toContain(
    "NEW.policy_generation_digest=NEW.cigl_profile_selection->'policyRenewal'->>'policyGenerationDigest'",
  );
  expect(ciglActivationGuardsSql).toContain("occurrence.state='REQUESTED'");
  expect(ciglActivationGuardsSql).toContain(
    'cohort.expected_predecessor_digest=NEW.predecessor_digest',
  );
});

it('binds a distinct configuration transition without combining policy changes or caller readiness', () => {
  const configurationTransition = {
    expectedConfigurationDigest: digest,
    configurationInputId: '019963de-8824-7000-8000-000000000005',
    configurationDigest: `sha256:${'cd'.repeat(32)}`,
  };
  expect(
    activateCiglProfilesSchema.parse({ ...command, configurationTransition })
      .configurationTransition,
  ).toEqual(configurationTransition);
  for (const change of [
    { expectedConfigurationDigest: undefined },
    { configurationInputId: undefined },
    { configurationDigest: undefined },
    { configurationInputId: command.targetRef },
    { configurationDigest: digest },
    { expectedConfigurationDigest: '0x1234' },
    { ready: true },
    { configurationCbor: [] },
  ])
    expect(
      activateCiglProfilesSchema.safeParse({
        ...command,
        configurationTransition: { ...configurationTransition, ...change },
      }).success,
    ).toBe(false);
  expect(
    activateCiglProfilesSchema.safeParse({
      ...command,
      configurationTransition,
      policyRenewal: {
        activationOccurrenceRef: ref('000000000006'),
        expectedRevision: '1',
        policyGenerationDigest: digest,
      },
    }).success,
  ).toBe(false);
  // Optional fields are absent in the legacy command and its signed document.
  expect(activateCiglProfilesSchema.parse(command)).toEqual(command);
});

it('binds explicit read bounds into the reviewed transition without changing legacy selections', () => {
  const configurationTransition = {
    expectedConfigurationDigest: digest,
    configurationInputId: '019963de-8824-7000-8000-000000000004',
    configurationDigest: `sha256:${'cd'.repeat(32)}`,
    readBlockAuthority: {
      mode: 'CANONICAL_RANGE',
      minimum_block: '9007199254740993',
      maximum_block: '9007199254740995',
    },
  };
  expect(
    activateCiglProfilesSchema.parse({ ...command, configurationTransition })
      .configurationTransition,
  ).toEqual(configurationTransition);
  expect(activateCiglProfilesSchema.parse(command)).toEqual(command);
  for (const readBlockAuthority of [
    null,
    {},
    { mode: 'LATEST' },
    { mode: 'CANONICAL_RANGE', minimum_block: '5', maximum_block: '4' },
  ]) {
    expect(
      activateCiglProfilesSchema.safeParse({
        ...command,
        configurationTransition: { ...configurationTransition, readBlockAuthority },
      }).success,
    ).toBe(false);
  }
});

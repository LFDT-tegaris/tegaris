import { beforeEach, expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { preflightCiglPolicyRenewal } from './policy-renewal-preflight.js';
import type { ActivateCiglProfiles } from './activation-contract.js';

const mocks = vi.hoisted(() => ({
  profile: vi.fn(),
  release: vi.fn(),
  read: vi.fn(),
  decode: vi.fn(),
  inputs: vi.fn(),
  core: vi.fn(),
}));
vi.mock('./profile-readback.js', () => ({ readCiglProfile: mocks.profile }));
vi.mock('../../../../module-registry/src/db/public-activation-store.js', () => ({
  releaseCandidate: mocks.release,
}));
vi.mock('../../../../module-registry/src/db/runtime-artifact-materialization.js', () => ({
  authorizeRuntimeArtifactRead: mocks.read,
}));
vi.mock('../../../../module-registry/src/domain/policy-semantics.js', () => ({
  validatePolicySemantics: mocks.decode,
}));
vi.mock('../../../../module-registry/src/db/policy-inputs.js', () => ({
  loadPolicyContractInputs: mocks.inputs,
}));
vi.mock('../core-command.js', () => ({ configurationCoreCommand: mocks.core }));
const id = (n: number) => `018f0000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const d = (v: string) => `sha256:${v.repeat(64)}`;
const bytes = (v: string) => Buffer.from(v.repeat(64), 'hex');
const scope = {
  participantId: id(101),
  privacyDomainId: id(201),
  principalId: id(111),
  operationId: id(501),
  actionIntentId: 'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1',
  actionIntentDigest: d('1'),
  idempotencyKey: 'renewal-proposal-source',
  targetId: id(301),
};
const selection = {
  profileId: 'urn:openpc:resource:' + id(601),
  profileRevision: '4',
  profileDigest: d('2'),
  compilationArtifactDigest: d('3'),
  grantSourcesDigest: d('4'),
};
const input = {
  actionIntentId: scope.actionIntentId,
  actionIntentDigest: scope.actionIntentDigest,
  reason: 'Inspect the exact current policy renewal.',
  targetRef: 'urn:openpc:resource:' + scope.targetId,
  expectedRevision: '106',
  expectedGenerationDigest: d('5'),
  participantEpoch: '8',
  profiles: [selection],
  policyRenewal: {
    activationOccurrenceRef: 'urn:openpc:resource:' + id(701),
    expectedRevision: '1',
    policyGenerationDigest: d('b'),
  },
} as ActivateCiglProfiles;
const source = {
  release_id: id(801),
  input_id: id(802),
  configuration_digest: bytes('c'),
  previous_cbor: Buffer.from([1]),
  previous_digest: bytes('a'),
  installed_profiles: [selection],
};
const next = { semantic_cbor: Buffer.from([2]), semantic_digest: bytes('b') };
const currentSources = {
  targetRuntimeId: input.targetRef,
  targetRevision: input.expectedRevision,
  installedCapsuleDigest: input.expectedGenerationDigest,
  participantEpoch: input.participantEpoch,
  grantSourcesDigest: selection.grantSourcesDigest,
};
const profile = () => ({
  profileId: selection.profileId,
  revision: selection.profileRevision,
  result: {
    profileDigest: selection.profileDigest,
    artifactDigest: selection.compilationArtifactDigest,
  },
  currentSources: { ...currentSources },
});
const client = (override?: (sql: string) => unknown[] | undefined) => {
  const query = vi.fn(async (sql: string) => {
    let rows = override?.(sql);
    if (rows === undefined) {
      if (sql.includes('lock_cigl_grant_sources')) rows = [];
      else if (sql.includes('from control.cigl_profile_version'))
        rows = [{ analysis_id: id(901), root_id: id(903) }];
      else if (sql.includes('from control.cigl_profile_method_source'))
        rows = [{ method_id: id(903) }];
      else if (sql.includes('select occurrence.release_bundle_id')) rows = [source];
      else if (sql.includes('from control.policy_version')) rows = [next];
      else if (sql.includes('runtime_artifact_input_payload'))
        rows = [{ configuration: Buffer.from([9]) }];
      else throw Error('unexpected owner query');
    }
    return { rows, rowCount: rows.length };
  });
  return { query } as unknown as PoolClient;
};
beforeEach(() => {
  vi.clearAllMocks();
  mocks.profile.mockResolvedValue(profile());
  mocks.release.mockResolvedValue({
    policyVersionId: id(904),
    dependencyClosureDigest: bytes('d'),
  });
  mocks.read.mockResolvedValue(undefined);
  mocks.decode.mockImplementation((value: number[]) => ({
    document: {
      participantId: scope.participantId,
      privacyDomainId: scope.privacyDomainId,
      marker: value[0],
    },
    digest: bytes(value[0] === 1 ? 'a' : 'b'),
  }));
  mocks.inputs.mockResolvedValue([{ assetId: id(903) }]);
  mocks.core.mockReturnValue({
    identity: 'PC-CIGL-POLICY-RENEWAL-1',
    authority: 'NONE',
    compatible: true,
    incompatibleMethods: [],
  });
});
it('passes only authoritative original bytes and selected method sources to the shared comparison', async () => {
  const db = client();
  await preflightCiglPolicyRenewal(db, scope, input);
  expect(mocks.core).toHaveBeenCalledWith(
    'VALIDATE_CIGL_POLICY_RENEWAL',
    expect.objectContaining({
      configurationCbor: [9],
      configurationDigest: 'c'.repeat(64),
      previousSemanticCbor: [1],
      previousSemanticDigest: 'a'.repeat(64),
      semanticCbor: [2],
      semanticDigest: 'b'.repeat(64),
      selectedMethodIds: [id(903)],
      participantId: scope.participantId,
      privacyDomainId: scope.privacyDomainId,
    }),
  );
  expect(mocks.read).toHaveBeenCalledWith(db, source.input_id);
  expect(mocks.release).toHaveBeenCalledWith(db, scope, source.release_id, bytes('b'));
  expect(
    vi
      .mocked(db.query)
      .mock.calls.every(([sql]) => !/^\s*(insert|update|delete)/iu.test(String(sql))),
  ).toBe(true);
});
it('does not inspect unrelated activation or configuration-transition operations', async () => {
  const db = client();
  await preflightCiglPolicyRenewal(db, scope, { ...input, policyRenewal: undefined });
  expect(db.query).not.toHaveBeenCalled();
});
it.each(['action', 'target'])('rejects foreign %s before source access', async (kind) => {
  const db = client();
  await expect(
    preflightCiglPolicyRenewal(
      db,
      kind === 'action' ? { ...scope, actionIntentId: 'ACT-PARTICIPANTS_READ_RESOURCE-V1' } : scope,
      kind === 'target' ? { ...input, targetRef: 'urn:openpc:resource:' + id(999) } : input,
    ),
  ).rejects.toMatchObject({ code: 'PC-AUTH-0005' });
  expect(db.query).not.toHaveBeenCalled();
});
it.each([
  'targetRuntimeId',
  'targetRevision',
  'installedCapsuleDigest',
  'participantEpoch',
  'grantSourcesDigest',
])('rejects stale %s before comparison', async (field) => {
  const changed = profile();
  Object.assign(changed.currentSources, { [field]: 'changed' });
  mocks.profile.mockResolvedValue(changed);
  await expect(preflightCiglPolicyRenewal(client(), scope, input)).rejects.toMatchObject({
    code: 'PC-DATA-6007',
  });
  expect(mocks.core).not.toHaveBeenCalled();
});
it('rejects incompatible permissions with a closed typed diagnostic and no write', async () => {
  mocks.core.mockReturnValue({
    identity: 'PC-CIGL-POLICY-RENEWAL-1',
    authority: 'NONE',
    compatible: false,
    incompatibleMethods: [id(903)],
  });
  await expect(preflightCiglPolicyRenewal(client(), scope, input)).rejects.toMatchObject({
    code: 'PC-DATA-6001',
    diagnosticBoundary: 'CIGL_POLICY_RENEWAL_INCOMPATIBLE',
  });
});
it.each(['profile', 'methods', 'source', 'successor', 'payload'])(
  'fails closed on missing %s source',
  async (stage) => {
    const fragments = {
      profile: 'from control.cigl_profile_version',
      methods: 'from control.cigl_profile_method_source',
      source: 'select occurrence.release_bundle_id',
      successor: 'from control.policy_version',
      payload: 'runtime_artifact_input_payload',
    };
    await expect(
      preflightCiglPolicyRenewal(
        client((sql) =>
          sql.includes(fragments[stage as keyof typeof fragments]) ? [] : undefined,
        ),
        scope,
        input,
      ),
    ).rejects.toBeDefined();
    expect(mocks.core).not.toHaveBeenCalled();
  },
);
it('rejects corrupt semantic identity and inconsistent/non-authorizing comparison outputs', async () => {
  mocks.decode.mockReturnValue({ document: {}, digest: bytes('f') });
  await expect(preflightCiglPolicyRenewal(client(), scope, input)).rejects.toMatchObject({
    code: 'PC-FACT-4001',
  });
  mocks.decode.mockImplementation((value: number[]) => ({
    document: {},
    digest: bytes(value[0] === 1 ? 'a' : 'b'),
  }));
  mocks.core.mockReturnValue({
    identity: 'PC-CIGL-POLICY-RENEWAL-1',
    authority: 'NONE',
    compatible: true,
    incompatibleMethods: [id(903)],
  });
  await expect(preflightCiglPolicyRenewal(client(), scope, input)).rejects.toMatchObject({
    code: 'PC-FACT-4001',
  });
  mocks.core.mockReturnValue({
    identity: 'PC-CIGL-POLICY-RENEWAL-1',
    authority: 'SERVING',
    compatible: true,
    incompatibleMethods: [],
  });
  await expect(preflightCiglPolicyRenewal(client(), scope, input)).rejects.toBeDefined();
});

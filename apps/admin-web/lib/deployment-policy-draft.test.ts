import { expect, it } from 'vitest';
import {
  changeDeploymentDraft,
  deploymentMaximumCost,
  editableBaseDeployment,
  emptyDeploymentDraft,
  readDeploymentDraft,
} from './deployment-policy-draft';

it('keeps exact gas and uint256 fee values above the JavaScript integer boundary', () => {
  let draft = readDeploymentDraft(
    changeDeploymentDraft(
      emptyDeploymentDraft(),
      'transactionPolicy.maximumGasLimit',
      '9007199254740993',
    ),
  )!;
  draft = readDeploymentDraft(
    changeDeploymentDraft(draft, 'transactionPolicy.maximumFeePerGas', `0x${'0'.repeat(63)}3`),
  )!;
  expect(deploymentMaximumCost(draft)).toBe('27021597764222979');
  expect(
    deploymentMaximumCost(
      readDeploymentDraft(
        changeDeploymentDraft(draft, 'transactionPolicy.maximumGasLimit', '18446744073709551616'),
      )!,
    ),
  ).toBeUndefined();
});

it('rejects duplicate, escaped duplicate, unknown and lossy import fields', () => {
  for (const value of [
    '{"profileId":"one","profileId":"two"}',
    '{"profileId":"one","\\u0070rofileId":"two"}',
    '{"ready":true}',
    '{"profileId":9007199254740993}',
    'null',
    '[]',
  ])
    expect(readDeploymentDraft(value)).toBeUndefined();
  const encoded = JSON.stringify(emptyDeploymentDraft(), null, 2);
  expect(readDeploymentDraft(encoded)).toEqual(emptyDeploymentDraft());
});

it('preserves retained unsupported modes and never silently converts them into the base profile', () => {
  const historical = {
    ...emptyDeploymentDraft(),
    approvalRequirement: 'MAKER_CHECKER',
    webauthnRequired: true,
    route: { mechanism: 'CREATE2', runtimeBindingId: 'retained-original' },
  };
  const bytes = JSON.stringify(historical);
  const read = readDeploymentDraft(bytes)!;
  expect(editableBaseDeployment(read)).toBe(false);
  expect(JSON.stringify(read)).toBe(bytes);
});

it('changes only a declared draft field and prevents prototype mutation', () => {
  const original = emptyDeploymentDraft();
  const changed = readDeploymentDraft(
    changeDeploymentDraft(original, 'artifact.initCode', '0x6000'),
  )!;
  expect(changed.artifact).toMatchObject({ initCode: '0x6000' });
  expect(original.artifact).toMatchObject({ initCode: '' });
  expect(changed.requiredRoles).toEqual(original.requiredRoles);
  for (const path of [
    '__proto__.toString',
    'artifact.__proto__.toString',
    'constructor.prototype.any',
    'undeclared',
    'artifact.undeclared',
  ])
    expect(() => changeDeploymentDraft(original, path, true)).toThrow(
      'Deployment draft field unavailable.',
    );
  expect({}.toString()).toBe('[object Object]');
});

it('carries only validated public resource identities, never transaction or authority material', async () => {
  const { deploymentPublicSelections } = await import('./deployment-policy-draft');
  const ref = 'urn:openpc:resource:018f0000-0000-7000-8000-000000000101';
  expect(
    deploymentPublicSelections({
      abiArtifactId: ref,
      deploymentIntentId: ref,
      definitionDigest: 'sha256:' + 'a'.repeat(64),
      signedTransaction: 'private',
      assertion: 'private',
      runtimeTargetId: 'foreign',
      privateKey: 'private',
    }),
  ).toEqual({
    abiArtifactId: ref,
    deploymentIntentId: ref,
    definitionDigest: 'sha256:' + 'a'.repeat(64),
  });
});

it('round-trips supported factory routes and keeps advanced or unknown fields uneditable', async () => {
  const { deploymentRouteDraft, readStructuredDeploymentDraft } =
    await import('./deployment-policy-draft');
  for (const mechanism of ['CREATE', 'CREATE2']) {
    const draft = { ...emptyDeploymentDraft(), route: deploymentRouteDraft(mechanism) };
    const bytes = JSON.stringify(draft);
    expect(readStructuredDeploymentDraft(bytes)).toEqual(draft);
    expect(editableBaseDeployment(draft)).toBe(true);
    const bad = { ...draft, route: { ...draft.route, arbitraryGrant: true } };
    expect(editableBaseDeployment(bad)).toBe(false);
    expect(readStructuredDeploymentDraft(JSON.stringify(bad))).toBeUndefined();
  }
  expect(() => deploymentRouteDraft('CREATE3')).toThrow();
});

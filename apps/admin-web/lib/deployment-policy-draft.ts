/** Browser draft helpers only. The owning schema, governed preview and native
 * runtime remain authoritative; these helpers cannot establish readiness. */
export const zeroDeploymentValue = `0x${'00'.repeat(32)}`;
export type DeploymentDraft = Record<string, unknown>;

export function deploymentPublicSelections(value: Record<string, unknown>): Record<string, string> {
  const result: Record<string, string> = {};
  for (const key of [
    'abiArtifactId',
    'deploymentPolicyId',
    'walletBindingId',
    'runtimeTargetId',
    'deploymentIntentId',
    'logicalContractId',
  ]) {
    const field = value[key];
    if (
      typeof field === 'string' &&
      /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
        field,
      )
    )
      result[key] = field;
  }
  if (
    typeof value.definitionDigest === 'string' &&
    /^sha256:[0-9a-f]{64}$/u.test(value.definitionDigest)
  )
    result.definitionDigest = value.definitionDigest;
  return result;
}

export function emptyDeploymentDraft(): DeploymentDraft {
  return {
    schemaVersion: '1.0.0',
    profileId: '',
    profileVersion: '1.0.0',
    assuranceLevel: 'A0',
    creationEvidence: 'COMPLETE_SINGLE_CREATION_CALL_AND_OPCODE_V1',
    chainId: '',
    networkId: '',
    genesisDigest: '',
    abiArtifactId: '',
    artifact: { mode: 'EXACT_INIT_CODE', initCode: '', runtimeCodeHash: '' },
    route: { mechanism: 'TRANSACTION_CREATE' },
    allowedSenders: [],
    requiredRoles: [],
    approvalRequirement: 'NONE',
    webauthnRequired: false,
    transactionPolicy: {
      version: 1,
      allowedTransactionTypes: [0, 1, 2],
      maximumValue: zeroDeploymentValue,
      maximumGasLimit: '',
      maximumFeePerGas: '',
      maximumPriorityFeePerGas: '',
      maximumRawTransactionBytes: 131072,
      maximumCalldataBytes: 32768,
      maximumAccessListAddresses: 128,
      maximumAccessListStorageKeys: 1024,
    },
    expiresAt: '',
  };
}

const object = (value: unknown): value is DeploymentDraft =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

/** Exact round-trip rejects duplicate/escaped duplicate keys and lossy JSON
 * numbers. Whitespace outside strings is harmless; signed originals are never
 * rewritten. This is a closed editor, not an arbitrary JSON import product. */
export function readDeploymentDraft(text: string): DeploymentDraft | undefined {
  return readExactConfigurationDraft(text, emptyDeploymentDraft());
}

export function readExactConfigurationDraft(
  text: string,
  defaults: DeploymentDraft,
  strictNested = false,
): DeploymentDraft | undefined {
  if (text === '') return structuredClone(defaults);
  if (text.length > 262144) return undefined;
  try {
    let compact = '',
      quoted = false,
      escaped = false;
    for (const character of text) {
      if (quoted) {
        compact += character;
        if (escaped) escaped = false;
        else if (character === '\\') escaped = true;
        else if (character === '"') quoted = false;
      } else if (character === '"') {
        quoted = true;
        compact += character;
      } else if (!/\s/u.test(character)) compact += character;
    }
    const parsed: unknown = JSON.parse(text);
    if (!object(parsed) || JSON.stringify(parsed) !== compact) return undefined;
    const known = (value: DeploymentDraft, shape: DeploymentDraft): boolean =>
      Object.keys(value).every(
        (key) =>
          Object.hasOwn(shape, key) &&
          (!strictNested ||
            !object(value[key]) ||
            (object(shape[key]) && known(value[key], shape[key]))),
      );
    if (!known(parsed, defaults)) return undefined;
    return parsed;
  } catch {
    return undefined;
  }
}

/** Closed editor shapes are configuration data. Unknown retained routes stay
 * uneditable; selecting a new supported route is an explicit draft operation. */
export function deploymentRouteDraft(mechanism: string, previous?: unknown): DeploymentDraft {
  if (mechanism === 'TRANSACTION_CREATE') return { mechanism };
  if (!['CREATE', 'CREATE2'].includes(mechanism))
    throw new Error('Unsupported creation mechanism.');
  const old = object(previous) ? previous : {};
  const route: DeploymentDraft = {
    mechanism,
    runtimeBindingId: old.runtimeBindingId ?? '',
    canonicalSignature:
      old.mechanism === mechanism
        ? (old.canonicalSignature ?? '')
        : mechanism === 'CREATE'
          ? 'deploy(bytes)'
          : 'deploy(bytes,bytes32)',
    codeHash: old.codeHash ?? '',
    adapterDigest: old.adapterDigest ?? '',
  };
  if (mechanism === 'CREATE2')
    Object.assign(route, {
      arguments: old.arguments ?? 'INIT_CODE_SALT',
      saltNamespaceDigest: old.saltNamespaceDigest ?? '',
      saltTransform: old.saltTransform ?? 'IDENTITY',
    });
  return route;
}

export function readStructuredDeploymentDraft(text: string): DeploymentDraft | undefined {
  const parsed = readDeploymentDraft(text);
  if (!parsed || !object(parsed.route)) return undefined;
  const mechanism = String(parsed.route.mechanism);
  if (!['TRANSACTION_CREATE', 'CREATE', 'CREATE2'].includes(mechanism)) return undefined;
  const shape = { ...emptyDeploymentDraft(), route: deploymentRouteDraft(mechanism) };
  return readExactConfigurationDraft(text, shape, true);
}

export function editableBaseDeployment(draft: DeploymentDraft): boolean {
  const route = draft.route,
    artifact = draft.artifact,
    transaction = draft.transactionPolicy;
  const mechanism = object(route) ? String(route.mechanism) : '';
  const routeShape = ['TRANSACTION_CREATE', 'CREATE', 'CREATE2'].includes(mechanism)
    ? deploymentRouteDraft(mechanism)
    : undefined;
  return (
    draft.schemaVersion === '1.0.0' &&
    draft.assuranceLevel === 'A0' &&
    draft.creationEvidence === 'COMPLETE_SINGLE_CREATION_CALL_AND_OPCODE_V1' &&
    object(route) &&
    routeShape !== undefined &&
    Object.keys(route).length === Object.keys(routeShape).length &&
    Object.keys(routeShape).every(
      (key) => Object.hasOwn(route, key) && typeof route[key] === 'string',
    ) &&
    (mechanism !== 'CREATE2' ||
      (['INIT_CODE_SALT', 'SALT_INIT_CODE'].includes(String(route.arguments)) &&
        ['IDENTITY', 'KECCAK_SENDER_SALT'].includes(String(route.saltTransform)))) &&
    object(artifact) &&
    artifact.mode === 'EXACT_INIT_CODE' &&
    object(transaction) &&
    transaction.version === 1 &&
    transaction.maximumValue === zeroDeploymentValue &&
    draft.approvalRequirement === 'NONE' &&
    draft.webauthnRequired === false
  );
}

export function deploymentDraftField(draft: DeploymentDraft, path: string): unknown {
  return path
    .split('.')
    .reduce<unknown>((value, part) => (object(value) ? value[part] : undefined), draft);
}

export function changeDeploymentDraft(
  draft: DeploymentDraft,
  path: string,
  value: unknown,
): string {
  const next = structuredClone(draft);
  const parts = path.split('.');
  if (parts.some((part) => ['__proto__', 'prototype', 'constructor'].includes(part)))
    throw new Error('Deployment draft field unavailable.');
  let parent = next;
  for (const part of parts.slice(0, -1)) {
    if (!Object.hasOwn(parent, part) || !object(parent[part]))
      throw new Error('Deployment draft field unavailable.');
    parent = parent[part];
  }
  const leaf = parts.at(-1)!;
  if (!Object.hasOwn(parent, leaf) || ['__proto__', 'prototype', 'constructor'].includes(leaf))
    throw new Error('Deployment draft field unavailable.');
  parent[leaf] = value;
  return JSON.stringify(next, null, 2);
}

export function deploymentMaximumCost(draft: DeploymentDraft): string | undefined {
  const gas = deploymentDraftField(draft, 'transactionPolicy.maximumGasLimit');
  const fee = deploymentDraftField(draft, 'transactionPolicy.maximumFeePerGas');
  if (
    typeof gas !== 'string' ||
    !/^[1-9][0-9]{0,19}$/u.test(gas) ||
    BigInt(gas) > 18446744073709551615n ||
    typeof fee !== 'string' ||
    !/^0x[0-9a-f]{64}$/u.test(fee)
  )
    return undefined;
  return (BigInt(gas) * BigInt(fee)).toString();
}

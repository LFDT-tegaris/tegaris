import { onboardingActions } from '../../packages/security-kernel/src/onboarding-identifiers.js';
import {
  humanSimulationPage,
  humanSimulationQuery,
} from '../../services/module-registry/src/human-simulation-contract.js';
/** Public projections only. Runtime/native owners retain semantic validation.
 * Run with the pinned TS toolchain; --check compares without writing sources.
 */
import { readFile, writeFile } from 'node:fs/promises';
import { z } from 'zod';
import { resolve } from 'node:path';
import { contractReadActions } from '../../packages/security-kernel/src/contract-read-actions.js';
import { participantAdministrativeReadActions } from '../../packages/security-kernel/src/administrative-operations.js';
import {
  abiArtifactResponseSchema,
  logicalContractResponseSchema,
  contractMethodPolicyResponseSchema,
  runtimeBindingResponseSchema,
} from '../../services/control-api/src/configuration/contract-assets.js';
import { EVM_LOG_TOPIC_COUNT } from '../../packages/security-kernel/src/evm-protocol.js';
import { eventVisibility } from '../../packages/security-kernel/src/event-visibility.js';
import { policySemanticSchemaVersions } from '../../services/module-registry/src/domain/policy-semantic-schema.js';
import {
  eventPolicyAuthoringSchema,
  eventPolicyWithdrawalSchema,
  eventPolicyLimits,
} from '../../services/module-registry/src/event-policy-contract.js';
import {
  eventAuthoringBasePageSchema,
  eventAuthoringBaseQuerySchema,
} from '../../services/module-registry/src/event-authoring-context-contract.js';
import {
  eventPolicyReadSchema,
  eventPolicyLifecycleReadSchema,
  eventPolicyReadQuerySchema,
} from '../../services/module-registry/src/event-policy-read-contract.js';
import { visibilitySimulationRequestSchema } from '../../services/module-registry/src/event-simulation-contract.js';
import { bindingEventCatalogueSchema } from '../../services/control-api/src/configuration/contract-abi/event-contracts.js';
import { runtimeBindingCatalogueRecordSchema } from '../../services/control-api/src/configuration/contract-abi/binding-record.js';
import {
  collectionResponseSchema,
  scopedReadSchema,
} from '../../services/control-api/src/configuration/resource-contracts.js';

type Schema = Record<string, unknown>;
function node(value: unknown): Schema {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw Error('Expected a schema object');
  return value as Schema;
}
function list(value: unknown): unknown[] {
  if (!Array.isArray(value)) throw Error('Expected schema alternatives');
  return value;
}
const props = (value: unknown) => node(node(value).properties);
const path = resolve('schemas/json/control-api.schema.json');
const original = await readFile(path, 'utf8');
const document = node(JSON.parse(original));
const definitions = node(document.$defs);
const projection = (schema: z.ZodType, definitionName?: string): Schema => {
  const { $schema: _, ...value } = z.toJSONSchema(schema, { reused: 'inline', cycles: 'ref' });
  void _;
  if (!value.$defs) return value;
  if (!definitionName || !/^[A-Za-z][A-Za-z0-9]*$/u.test(definitionName))
    throw Error('Recursive schema requires its containing public definition');
  // Zod's local references address its document root. The projection is nested
  // under this public definition, so preserve that exact reference scope.
  const scoped = (input: unknown): unknown => {
    if (Array.isArray(input)) return input.map(scoped);
    if (input === null || typeof input !== 'object') return input;
    return Object.fromEntries(
      Object.entries(input).map(([key, child]) => [
        key,
        key === '$ref' && typeof child === 'string' && child.startsWith('#/$defs/')
          ? `#/$defs/${definitionName}/$defs/${child.slice('#/$defs/'.length)}`
          : scoped(child),
      ]),
    );
  };
  return node(scoped(value));
};
const copy = <T>(value: T): T => structuredClone(value);
const ref = (name: string) => ({ $ref: `#/$defs/${name}` });
const object = (properties: Schema, required = Object.keys(properties)): Schema => ({
  type: 'object',
  additionalProperties: false,
  properties,
  required,
});
const legacy = copy(definitions.PolicySemanticDocumentV1 ?? definitions.PolicySemanticDocument);
const uuid = props(legacy).participantId;
definitions.EventPolicyAuthoring = projection(eventPolicyAuthoringSchema);
definitions.EventPolicyWithdrawal = projection(eventPolicyWithdrawalSchema);
const role = props(definitions.EventPolicyAuthoring).roleId;
const digest = props(definitions.EventPolicyAuthoring).abiDigest;
const firstRule = node(props(definitions.EventPolicyAuthoring).events).items;
const block = props(firstRule).fromBlock;
const predecessor = object({ generationId: uuid, generationDigest: digest, policyVersionId: uuid });
node(definitions.EventPolicyAuthoring).$comment =
  'Owner additionally checks uint64 bounds, ordered block intervals, unique events and current exact references.';
definitions.EventAuthoringBasePage = projection(eventAuthoringBasePageSchema);
definitions.EventPolicyAuthoringRead = projection(eventPolicyReadSchema);
definitions.EventPolicyLifecycleRead = projection(eventPolicyLifecycleReadSchema);
definitions.EventPolicyReadResponse = {
  oneOf: [ref('EventPolicyAuthoringRead'), ref('EventPolicyLifecycleRead')],
};
definitions.BindingEventCatalogue = projection(bindingEventCatalogueSchema);
definitions.RuntimeBindingRead = projection(runtimeBindingResponseSchema);
definitions.AbiArtifactCataloguePage = projection(
  collectionResponseSchema(abiArtifactResponseSchema),
  'AbiArtifactCataloguePage',
);
definitions.LogicalContractCataloguePage = projection(
  collectionResponseSchema(logicalContractResponseSchema),
);
definitions.ContractMethodCataloguePage = projection(
  collectionResponseSchema(contractMethodPolicyResponseSchema),
);
definitions.RuntimeBindingCataloguePage = projection(
  collectionResponseSchema(runtimeBindingCatalogueRecordSchema),
);
definitions.HumanSimulationPage = projection(humanSimulationPage);
definitions.VisibilitySimulationRequest = projection(visibilitySimulationRequestSchema);
node(definitions.VisibilitySimulationRequest).$comment =
  'Owner validates related human/assignment/sample fields, exact uint64 values and prospective ABI sample meaning.';
definitions.EventFilter = object(
  {
    indexedTopics: {
      type: 'object',
      patternProperties: {
        [`^[1-${EVM_LOG_TOPIC_COUNT - 1}]$`]: {
          type: 'array',
          minItems: 1,
          maxItems: eventPolicyLimits.alternatives,
          uniqueItems: true,
          items: { type: 'string', pattern: '^0x[0-9a-f]{64}$' },
        },
      },
      additionalProperties: false,
    },
    fromBlock: block,
    toBlock: block,
  },
  ['indexedTopics'],
);
node(definitions.EventFilter).$comment =
  'Native core validates inclusive uint64 interval and ABI-owned indexed layout; topic alternatives use canonical words.';
const selector = list(node(definitions.VisibilityPolicySelector).oneOf).find(
  (value) => node(props(value).kind).const === 'EVENT',
);
if (!selector || node(props(legacy).schemaVersion).const !== policySemanticSchemaVersions.legacy)
  throw Error('Unsupported legacy event schema');
const policy = node(copy(definitions.VisibilityPolicy));
Object.assign(props(policy), {
  ownerPolicyId: uuid,
  eventFilter: ref('EventFilter'),
  selector: copy(selector),
  subject: object({ kind: { const: 'ROLE' }, roleId: role }),
  mode: { const: 'STATIC' },
  purpose: { const: eventVisibility.purpose },
  conditions: { ...node(props(policy).conditions), maxItems: 0 },
  requiredRoles: { type: 'array', minItems: 1, maxItems: 1, items: role },
});
policy.required = [...list(policy.required), 'ownerPolicyId'];
policy.$comment =
  'Native core requires requiredRoles[0] to equal subject.roleId, and complete standard-log disclosure for ALLOW.';
definitions.RoleEventVisibilityPolicy = policy;
const rpc = node(copy(node(props(legacy).rpcPolicies).items));
props(rpc).schemaVersion = { const: policySemanticSchemaVersions.roleEvents };
props(rpc).eventScope = object({ ownerPolicyId: uuid, runtimeBindingId: uuid, roleId: role });
rpc.required = [...list(rpc.required), 'eventScope'];
definitions.EventRpcSurfacePolicy = rpc;
definitions.PolicySemanticDocumentV1 = legacy;
const successor = node(copy(legacy));
props(successor).schemaVersion = { const: policySemanticSchemaVersions.roleEvents };
node(props(successor).visibilityPolicies).items = {
  oneOf: [ref('VisibilityPolicy'), ref('RoleEventVisibilityPolicy')],
};
node(props(successor).rpcPolicies).items = {
  oneOf: [copy(node(props(legacy).rpcPolicies).items), ref('EventRpcSurfacePolicy')],
};
props(successor).eventComposition = object({
  ownerPolicyId: uuid,
  predecessor: { anyOf: [predecessor, { type: 'null' }] },
});
definitions.PolicySemanticDocumentV11 = successor;
const lifecycle = node(copy(successor));
props(lifecycle).schemaVersion = { const: policySemanticSchemaVersions.eventLifecycle };
node(props(lifecycle).moduleBindings).maxItems = 64;
const identity = object({
  runtimeBindingId: uuid,
  bindingRevision: props(definitions.EventPolicyAuthoring).bindingRevision,
  abiDigest: digest,
  roleId: role,
});
props(lifecycle).eventComposition = {
  oneOf: [
    object({
      ownerPolicyId: uuid,
      predecessor: { anyOf: [predecessor, { type: 'null' }] },
      kind: { const: 'UPSERT' },
      identity,
    }),
    object({
      ownerPolicyId: uuid,
      predecessor,
      kind: { const: 'WITHDRAW' },
      identity,
      sourcePolicyVersionId: uuid,
    }),
  ],
};
lifecycle.required = [...list(lifecycle.required), 'eventComposition'];
lifecycle.$comment =
  'Native owner validates exact owned event/RPC relationships and preserved identity. Empty contribution is valid only for explicit WITHDRAW; previous schema bytes are unchanged.';
definitions.PolicySemanticDocumentV12 = lifecycle;
definitions.PolicySemanticDocument = {
  oneOf: [
    ref('PolicySemanticDocumentV1'),
    ref('PolicySemanticDocumentV11'),
    ref('PolicySemanticDocumentV12'),
  ],
};
const request = node(definitions.CreatePolicyVersionRequest);
request.oneOf = list(request.oneOf).filter(
  (branch) => !props(branch).eventAuthoring && !props(branch).eventWithdrawal,
);
const originalAuthoring = list(request.oneOf).find((branch) => props(branch).semanticDocument);
if (!originalAuthoring) throw Error('Missing semantic-document request');
// New event meaning is materialized only from owner-checked references.
props(originalAuthoring).semanticDocument = ref('PolicySemanticDocumentV1');
const authoring = node(copy(originalAuthoring));
delete props(authoring).semanticDocument;
props(authoring).eventAuthoring = ref('EventPolicyAuthoring');
authoring.required = list(authoring.required).map((key) =>
  key === 'semanticDocument' ? 'eventAuthoring' : key,
);
list(request.oneOf).push(authoring);
const withdrawal = node(copy(authoring));
delete props(withdrawal).eventAuthoring;
props(withdrawal).eventWithdrawal = ref('EventPolicyWithdrawal');
withdrawal.required = list(withdrawal.required).map((key) =>
  key === 'eventAuthoring' ? 'eventWithdrawal' : key,
);
list(request.oneOf).push(withdrawal);
const output = JSON.stringify(document, null, 2) + '\n';
if (process.argv.includes('--check')) {
  if (output !== original) throw Error('Event contract projections are stale');
} else await writeFile(path, output);
console.log('Event owner/public schema projections current');

// JSON flow objects are valid YAML; replace only these path entries, preserving
// unrelated public contract text and its existing formatting.
const apiPath = resolve('schemas/openapi/openpc-control-api.openapi.yaml');
const apiOriginal = await readFile(apiPath, 'utf8');
let api = apiOriginal;
const parameter = (name: string) => ({ $ref: `#/components/parameters/${name}` });
const id = (name: string, kind: string) => ({
  in: 'path',
  name,
  required: true,
  schema: {
    type: 'string',
    pattern: `^urn:openpc:${kind}:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
  },
});
const queryParameter = (name: string, schema: z.ZodObject) => {
  const field = schema.shape[name];
  if (!field) throw Error('Unknown owner query field');
  return {
    in: 'query',
    name,
    required: !field.isOptional(),
    schema: props(projection(schema))[name],
  };
};
const routes = [
  {
    path: '/api/v1/logical-contract-assets',
    operation: 'listLogicalContractAssets',
    schema: 'LogicalContractCataloguePage',
    action: contractReadActions.logicalContracts,
    parameters: ['limit', 'cursor', 'filter', 'sort'].map((name) =>
      queryParameter(name, scopedReadSchema),
    ),
    description:
      'Bounded authorized logical-contract inventory, including unbound assets. Filters: displayName and logicalName. Collection admission and per-resource disclosure remain required.',
  },
  {
    path: '/api/v1/contract-method-policies',
    operation: 'listContractMethodPolicies',
    schema: 'ContractMethodCataloguePage',
    action: contractReadActions.methods,
    parameters: ['limit', 'cursor', 'filter', 'sort'].map((name) =>
      queryParameter(name, scopedReadSchema),
    ),
    description:
      'Bounded authorized method permission inventory. Filters: runtimeBindingId, canonicalSignature and state. Registration does not establish live serving.',
  },
  {
    path: '/api/v1/abi-artifacts',
    operation: 'findReusableAbiArtifact',
    schema: 'AbiArtifactCataloguePage',
    action: contractReadActions.abis,
    parameters: ['limit', 'cursor', 'filter', 'sort'].map((name) =>
      queryParameter(name, scopedReadSchema),
    ),
    description:
      'Bounded ABI inventory with optional exact canonical digest lookup: filter=abiDigest:eq:sha256:<digest>. Only independently authorized artifacts are returned; registration and runtime access remain separate.',
  },
  {
    path: '/api/v1/policy-human-simulation-authorities',
    operation: 'listHumanSimulationAuthorities',
    schema: 'HumanSimulationPage',
    action: undefined,
    actions: {
      eth_getLogs: onboardingActions.readParticipants,
      eth_call: participantAdministrativeReadActions.modules,
      eth_sendRawTransaction: participantAdministrativeReadActions.modules,
    },
    parameters: ['method', 'search', 'cursor', 'limit'].map((name) =>
      queryParameter(name, humanSimulationQuery),
    ),
    description:
      'Prospective independent human/assignment choices. Event discovery requires Participant collection and per-identity/role/assignment read authority; it requires no wallet or RPC lease. Legacy call/write discovery retains its module-read gate. Results never grant runtime authority.',
  },
  {
    path: '/api/v1/contract-runtime-bindings',
    operation: 'listContractRuntimeBindings',
    schema: 'RuntimeBindingCataloguePage',
    action: contractReadActions.bindings,
    parameters: ['limit', 'cursor', 'filter', 'sort', 'chainId'].map((name) =>
      queryParameter(name, scopedReadSchema),
    ),
    description:
      'Authorized bound-contract catalogue. Address search uses filter=contractAddress:prefix:<address>; chainId/state, logicalContractId and abiArtifactId are registered filters. Counts/cursors are scoped, never RPC authority.',
  },
  {
    path: '/api/v1/contract-runtime-bindings/{runtimeBindingId}',
    operation: 'getContractRuntimeBinding',
    schema: 'RuntimeBindingRead',
    action: contractReadActions.binding,
    parameters: [id('runtimeBindingId', 'resource')],
    description: 'Read the exact authorized contract binding; existence grants no chain access.',
  },
  {
    path: '/api/v1/contract-runtime-bindings/{runtimeBindingId}/events',
    operation: 'getContractBindingEvents',
    schema: 'BindingEventCatalogue',
    action: contractReadActions.binding,
    parameters: [id('runtimeBindingId', 'resource')],
    description:
      'Bounded events derived from the exact admitted ABI/revision; unsupported layouts are explicit.',
  },
  {
    path: '/api/v1/policy-versions/event-authoring-bases',
    operation: 'listEventAuthoringBases',
    schema: 'EventAuthoringBasePage',
    action: participantAdministrativeReadActions.policyVersions,
    parameters: ['limit', 'cursor'].map((name) =>
      queryParameter(name, eventAuthoringBaseQuerySchema),
    ),
    description:
      'Authorized stored active composition sources. ACTIVE does not establish current native serving.',
  },
  {
    path: '/api/v1/policy-versions/{policyVersionId}/event-authoring',
    operation: 'getEventPolicyAuthoring',
    schema: 'EventPolicyReadResponse',
    action: participantAdministrativeReadActions.policyVersion,
    parameters: [
      id('policyVersionId', 'policy-version'),
      queryParameter('representation', eventPolicyReadQuerySchema),
    ],
    description:
      'Omit representation for the historical read shape. EVENT_LIFECYCLE_V1 explicitly represents withdrawal, zero events, pinned selectors and separate metadata availability; independently requires binding read authority.',
  },
];
for (const route of routes) {
  const operation = {
    'operationId': route.operation,
    'description': route.description,
    'tags': ['Policies'],
    'security': [{ bffSession: [] }],
    'x-openpc-action-intent': route.action,
    ...('actions' in route ? { 'x-openpc-action-intents-by-query-method': route.actions } : {}),
    'parameters': [
      ...[
        'RequestId',
        'CorrelationId',
        'ApiVersion',
        'ParticipantContext',
        'PrivacyDomainContext',
      ].map(parameter),
      ...route.parameters,
    ],
    'responses': {
      '200': {
        description: 'Authorized owner result. Cache-Control: no-store.',
        content: {
          'application/json': {
            schema: { $ref: `../json/control-api.schema.json#/$defs/${route.schema}` },
          },
        },
      },
      ...Object.fromEntries(
        [400, 401, 403, 404, 409, 503].map((code) => [
          String(code),
          { $ref: `#/components/responses/Problem${code}` },
        ]),
      ),
      '500': {
        description: 'Unexpected owner failure.',
        content: {
          'application/problem+json': { schema: { $ref: '../json/problem.schema.json' } },
        },
      },
    },
  };
  const header = `  ${route.path}:\n`;
  const block =
    header +
    JSON.stringify({ get: operation }, null, 2)
      .split('\n')
      .map((line) => '    ' + line)
      .join('\n') +
    '\n';
  const start = api.indexOf(header);
  if (start >= 0) {
    const after = start + header.length;
    const next = api.slice(after).search(/\n(?= {2}\S|[A-Za-z])/);
    if (next < 0) throw Error('Cannot locate public path boundary');
    api = api.slice(0, start) + block + api.slice(after + next + 1);
  } else {
    const end = api.indexOf('\nservers:');
    if (end < 0) throw Error('Cannot locate paths boundary');
    api = api.slice(0, end + 1) + block + api.slice(end + 1);
  }
}
if (process.argv.includes('--check')) {
  if (api !== apiOriginal) throw Error('Event OpenAPI paths are stale');
} else await writeFile(apiPath, api);
console.log('Event public paths current');

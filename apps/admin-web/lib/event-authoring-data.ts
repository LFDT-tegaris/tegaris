import { z } from 'zod';
import { eventAuthoringBasePageSchema } from '../../../services/module-registry/src/event-authoring-context-contract';
import { eventPolicyLifecycleReadSchema } from '../../../services/module-registry/src/event-policy-read-contract';
import {
  eventContractPageSchema,
  selectedEventCatalogueSchema,
  type EventContractChoice,
} from './workbench-shared/lib/event-contracts';
import {
  sameSimulationActor,
  simulationActor,
  uuidV7,
  type SimulationActor,
} from './event-simulation';
import { authorizedActionSchema } from '../../../packages/ui-shell/src/contracts';
import { verifySessionActor } from './verify-session-actor';

async function checked<T>(
  response: Response,
  schema: z.ZodType<T>,
  actor: SimulationActor,
  signal: AbortSignal,
): Promise<T> {
  if (!response.ok) throw Error('The owner could not provide authoring choices.');
  const value = schema.parse(await response.json());
  const identity = z.object({ actor: simulationActor }).parse(value).actor;
  if (!sameSimulationActor(identity, actor)) throw Error('The workspace context changed.');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}

export async function loadEventAuthoringBases(
  actor: SimulationActor,
  signal: AbortSignal,
  cursor?: string,
) {
  const query = new URLSearchParams(cursor ? { cursor } : {});
  return checked(
    await fetch(`/api/v1/ui/event-policy-bases?${query}`, {
      cache: 'no-store',
      signal,
    }),
    eventAuthoringBasePageSchema.extend({ actor: simulationActor }),
    actor,
    signal,
  );
}

export async function loadEventAuthoringSource(
  actor: SimulationActor,
  versionId: string,
  policySetId: string,
  signal: AbortSignal,
) {
  if (!z.uuidv7().safeParse(versionId).success || !z.uuidv7().safeParse(policySetId).success)
    throw Error('Invalid source version.');
  const query = new URLSearchParams({
    versionId,
    representation: 'EVENT_LIFECYCLE_V1',
  });
  const result = await checked(
    await fetch(`/api/v1/ui/event-policy-records?${query}`, {
      cache: 'no-store',
      signal,
    }),
    z.object({
      actor: simulationActor,
      record: eventPolicyLifecycleReadSchema,
    }),
    actor,
    signal,
  );
  if (
    result.record.policyVersionId !== `urn:openpc:policy-version:${versionId}` ||
    result.record.policySetId !== `urn:openpc:policy-set:${policySetId}`
  )
    throw Error('Source identity changed.');
  return result.record;
}

/** Recheck a saved edit/clone source against its immutable owner projection. */
export async function verifyEventAuthoringSource(
  actor: SimulationActor,
  source: z.infer<typeof eventPolicyLifecycleReadSchema>,
  signal: AbortSignal,
) {
  const record = await loadEventAuthoringSource(
    actor,
    source.policyVersionId.slice(-36),
    source.policySetId.slice(-36),
    signal,
  );
  const identity = (record: z.infer<typeof eventPolicyLifecycleReadSchema>) => ({
    policyVersionId: record.policyVersionId,
    policySetId: record.policySetId,
    semanticVersion: record.semanticVersion,
    kind: record.kind,
    sourcePolicyVersionId: record.sourcePolicyVersionId,
    roleId: record.roleId,
    runtimeBindingId: record.runtimeBindingId,
    bindingRevision: record.bindingRevision,
    abiDigest: record.abiDigest,
    events: record.events.map((event) => ({
      policyId: event.policyId,
      signature: event.signature,
      fromBlock: event.filter.fromBlock,
      toBlock: event.filter.toBlock,
      topics: Object.entries(event.filter.indexedTopics).sort(([a], [b]) => a.localeCompare(b)),
    })),
  });
  if (JSON.stringify(identity(record)) !== JSON.stringify(identity(source)))
    throw Error('The saved source does not match its owner record.');
  return record;
}
export async function loadEventAuthoringContracts(
  actor: SimulationActor,
  address: string,
  signal: AbortSignal,
  cursor?: string,
  chainId?: string,
) {
  if (!/^0x[0-9a-fA-F]{0,40}$/u.test(address))
    throw Error('Enter an address prefix beginning with 0x.');
  if (chainId && !/^[1-9][0-9]{0,19}$/u.test(chainId)) throw Error('Enter a valid chain ID.');
  const query = new URLSearchParams({
    address,
    ...(cursor ? { cursor } : {}),
    ...(chainId ? { chainId } : {}),
  });
  const page = await checked(
    await fetch(`/api/v1/ui/event-contracts?${query}`, {
      cache: 'no-store',
      signal,
    }),
    eventContractPageSchema,
    actor,
    signal,
  );
  if (
    page.items.length > 10 ||
    page.items.some(
      (item) =>
        !item.contractAddress.toLowerCase().startsWith(address.toLowerCase()) ||
        (chainId && item.chainId !== chainId),
    )
  )
    throw Error('Contract search scope changed.');
  return page;
}
export async function loadEventAuthoringCatalogue(
  actor: SimulationActor,
  contract: EventContractChoice,
  signal: AbortSignal,
) {
  const query = new URLSearchParams({ bindingId: contract.runtimeBindingId });
  const page = await checked(
    await fetch(`/api/v1/ui/event-contracts?${query}`, {
      cache: 'no-store',
      signal,
    }),
    selectedEventCatalogueSchema,
    actor,
    signal,
  );
  if (
    contract.state !== 'BOUND' ||
    page.runtimeBindingId !== contract.runtimeBindingId ||
    page.bindingRevision !== contract.revision ||
    page.abiDigest !== contract.abiDigest
  )
    throw Error('The binding or ABI changed. Select the contract again.');
  return page;
}
const runtimeRolePage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          id: z.uuidv7(),
          participantId: z.uuidv7(),
          displayName: z.string().min(1),
          state: z.literal('ACTIVE'),
          roleClass: z.literal('RUNTIME'),
          roleId: z
            .string()
            .regex(
              /^urn:openpc:role:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
            ),
        }),
      }),
    )
    .max(10),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
export async function loadEventRuntimeRoles(
  actor: SimulationActor,
  search: string,
  signal: AbortSignal,
  cursor?: string,
) {
  if (search.trim().length > 160) throw Error('Role search is too long.');
  const query = new URLSearchParams({
    search: search.trim(),
    state: 'ACTIVE',
    roleClass: 'RUNTIME',
    view: 'summary',
    limit: '10',
    ...(cursor ? { cursor } : {}),
  });
  const page = await checked(
    await fetch(`/api/v1/ui/role-catalogue?${query}`, {
      cache: 'no-store',
      signal,
    }),
    runtimeRolePage,
    actor,
    signal,
  );
  if (
    page.authorizedEmpty !== (page.items.length === 0 && page.nextCursor === null) ||
    page.items.some(
      ({ effect }) =>
        effect.participantId !== actor.participantId ||
        effect.roleId !== `urn:openpc:role:${effect.id}`,
    )
  )
    throw Error('Runtime role scope changed.');
  return page;
}

/** Discover the exact owner action in the current Participant authority snapshot. */
export async function loadEventVersionAction(actor: SimulationActor, signal: AbortSignal) {
  const requestId = uuidV7(),
    correlationId = uuidV7();
  const response = await fetch('/api/v1/ui/process-domains/policy-author-compose-simulate', {
    cache: 'no-store',
    credentials: 'same-origin',
    signal,
    headers: {
      'OpenPC-API-Version': '1',
      'OpenPC-Participant-ID': `urn:openpc:participant:${actor.participantId}`,
      'X-Request-ID': requestId,
      'X-Correlation-ID': correlationId,
    },
  });
  if (
    !response.ok ||
    response.headers.get('x-request-id') !== requestId ||
    response.headers.get('x-correlation-id') !== correlationId
  )
    throw Error('Event authoring authority is unavailable.');
  const snapshot = z
    .object({
      authorityGeneration: z.string(),
      truthState: z.literal('SUCCESS'),
      completeness: z.literal('COMPLETE'),
      freshness: z.object({ state: z.literal('CURRENT') }),
      scope: z.object({
        plane: z.literal('PARTICIPANT'),
        participantId: z.string(),
        privacyDomainId: z.string(),
      }),
      authorizedActions: z.array(authorizedActionSchema),
    })
    .parse(await response.json());
  if (
    snapshot.authorityGeneration !== actor.contextEpoch ||
    snapshot.scope.participantId !== `urn:openpc:participant:${actor.participantId}` ||
    snapshot.scope.privacyDomainId !== `urn:openpc:privacy-domain:${actor.privacyDomainId}`
  )
    throw Error('The workspace context changed.');
  const action = snapshot.authorizedActions.find(
    (item) => item.operationId === 'createPolicyVersion',
  );
  if (
    !action ||
    action.actionIntentId !== 'ACT-POLICY_VERSIONS_CREATE_RESOURCE-V1' ||
    action.method !== 'POST' ||
    action.path !==
      '/api/v1/ui/process-domains/policy-author-compose-simulate/actions/create-version'
  )
    throw Error('Event version creation is not available in this workspace.');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return action;
}

/** A restored selection is usable only if its exact owner record is still active. */
export async function loadEventRuntimeRole(
  actor: SimulationActor,
  id: string,
  signal: AbortSignal,
) {
  const { loadRole } = await import('./roles');
  const role = await loadRole(actor, id, signal);
  if (role.state !== 'ACTIVE' || role.roleClass !== 'RUNTIME')
    throw Error('The selected runtime role is no longer active.');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return role;
}

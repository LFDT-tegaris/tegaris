import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';

export async function loadInteractionBinding(
  actor: SimulationActor,
  bindingId: string,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ category: 'bindings', id: bindingId });
  const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
    cache: 'no-store',
    signal,
  });
  const value = z
    .object({
      actor: simulationActor,
      item: z.object({
        category: z.literal('bindings'),
        record: z.object({
          runtimeBindingId: z.string(),
          logicalContractId: z.string(),
          displayName: z.string().optional(),
          logicalName: z.string().optional(),
        }),
      }),
    })
    .parse(response.ok ? await response.json() : undefined);
  if (!sameSimulationActor(value.actor, actor) || value.item.record.runtimeBindingId !== bindingId)
    throw Error('Deployment context changed');
  const contractParams = new URLSearchParams({
    category: 'assets',
    id: value.item.record.logicalContractId,
  });
  const contractResponse = await fetch(`/api/v1/ui/contract-catalogue?${contractParams}`, {
    cache: 'no-store',
    signal,
  });
  let displayName: string | undefined;
  if (contractResponse.ok) {
    const contract = z
      .object({
        actor: simulationActor,
        item: z.object({
          category: z.literal('assets'),
          record: z.object({ logicalContractId: z.string(), displayName: z.string() }),
        }),
      })
      .parse(await contractResponse.json());
    if (
      !sameSimulationActor(contract.actor, actor) ||
      contract.item.record.logicalContractId !== value.item.record.logicalContractId
    )
      throw Error('Contract context changed');
    displayName = contract.item.record.displayName;
  }
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return { ...value.item.record, displayName: displayName ?? value.item.record.displayName };
}

export async function loadInteractionGrantMethod(
  actor: SimulationActor,
  bindingId: string,
  selector: string,
  signal: AbortSignal,
) {
  const signatures = new Set<string>(),
    seen = new Set<string>();
  let cursor: string | undefined;
  do {
    const params = new URLSearchParams({
      category: 'methods',
      view: 'summary',
      field: 'runtimeBindingId',
      value: bindingId,
      limit: '25',
      ...(cursor ? { cursor } : {}),
    });
    const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
      cache: 'no-store',
      signal,
    });
    const page = z
      .object({
        actor: simulationActor,
        nextCursor: z.string().nullable(),
        items: z.array(
          z.object({
            category: z.literal('methods'),
            record: z.object({
              runtimeBindingId: z.string(),
              selector: z.string(),
              canonicalSignature: z.string(),
            }),
          }),
        ),
      })
      .parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(page.actor, actor) ||
      page.items.some(({ record }) => record.runtimeBindingId !== bindingId)
    )
      throw Error('Method context changed');
    for (const { record } of page.items)
      if (record.selector === selector) signatures.add(record.canonicalSignature);
    cursor = page.nextCursor ?? undefined;
    if (cursor && seen.has(cursor)) throw Error('Method listing repeated a cursor');
    if (cursor) seen.add(cursor);
  } while (cursor);
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return signatures.size === 1 ? [...signatures][0]! : null;
}

export async function loadInteractionAnalysisMethod(
  actor: SimulationActor,
  bindingId: string,
  id: string,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ category: 'methods', id });
  const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
    cache: 'no-store',
    signal,
  });
  const value = z
    .object({
      actor: simulationActor,
      item: z.object({
        category: z.literal('methods'),
        record: z.object({
          contractMethodPolicyId: z.string(),
          runtimeBindingId: z.string(),
          canonicalSignature: z.string(),
        }),
      }),
    })
    .parse(response.ok ? await response.json() : undefined);
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.item.record.contractMethodPolicyId !== id ||
    value.item.record.runtimeBindingId !== bindingId
  )
    throw Error('Method context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value.item.record.canonicalSignature;
}

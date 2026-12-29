'use client';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  contractCatalogueDetail,
  contractCataloguePage,
  contractRecordId,
} from './workbench-shared/lib/contract-catalogue';
import { contractMethodRows } from './workbench-shared/lib/contract-method-rows';
import { entry as abiEntry } from './workbench-shared/lib/abi-functions';
import { simulationActor } from './event-simulation';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';

const assignedMethods = z.object({
  actor: simulationActor,
  runtimeBindingId: z.string(),
  abiDigest: z.string(),
  definitions: z.array(abiEntry),
});

/** Binding search uses the owner's exact address filter; linked records are read independently. */
export function useMethodOptions(
  actor: SimulationActor,
  enabled: boolean,
  selectedBinding: string,
  suggestedBinding: string,
  includeAbi = true,
) {
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(timer);
  }, [input]);
  const scope = [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const invalidAddress = !!search && !/^0x[0-9a-fA-F]{40}$/u.test(search);
  const bindings = useQuery({
    queryKey: ['method-binding-options', ...scope, search],
    enabled: enabled && !invalidAddress,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        category: 'bindings',
        view: 'summary',
        limit: '10',
        ...(search ? { field: 'contractAddress', value: search } : {}),
      });
      const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = contractCataloguePage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.items.some((item) => item.category !== 'bindings')
      )
        throw Error('Binding context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  async function detail(id: string, signal: AbortSignal) {
    const params = new URLSearchParams({ category: 'bindings', id });
    const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
      cache: 'no-store',
      signal,
    });
    const value = contractCatalogueDetail.parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(value.actor, actor) ||
      value.item.category !== 'bindings' ||
      contractRecordId(value.item) !== id
    )
      throw Error('Contract selection changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return value.item;
  }
  const listedSelected = bindings.data?.items.find(
    (item) => item.category === 'bindings' && item.record.runtimeBindingId === selectedBinding,
  );
  const listedSuggested = bindings.data?.items.find(
    (item) => item.category === 'bindings' && item.record.runtimeBindingId === suggestedBinding,
  );
  const selected = useQuery({
    queryKey: ['method-binding', ...scope, selectedBinding],
    enabled: enabled && !!selectedBinding && !bindings.isPending && !listedSelected,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => detail(selectedBinding, signal),
  });
  const suggested = useQuery({
    queryKey: ['method-binding', ...scope, suggestedBinding],
    enabled:
      enabled &&
      !!suggestedBinding &&
      !bindings.isPending &&
      !listedSuggested &&
      suggestedBinding !== selectedBinding,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => detail(suggestedBinding, signal),
  });
  const selectedItem = listedSelected ?? selected.data;
  const suggestedItem =
    listedSuggested ?? (suggestedBinding === selectedBinding ? selectedItem : suggested.data);
  const binding = selectedItem?.category === 'bindings' ? selectedItem.record : undefined;
  const suggestion = suggestedItem?.category === 'bindings' ? suggestedItem.record : undefined;
  const abi = useQuery({
    queryKey: ['assigned-methods', ...scope, binding?.runtimeBindingId, binding?.abiDigest],
    enabled: enabled && includeAbi && !!binding && binding.state === 'BOUND',
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!binding) throw Error('Binding unavailable');
      const query = new URLSearchParams({
        bindingId: binding.runtimeBindingId,
        kind: 'methods',
        include: 'abi',
      });
      const response = await fetch(`/api/v1/ui/event-contracts?${query}`, {
        cache: 'no-store',
        signal,
      });
      const result = assignedMethods.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(result.actor, actor) ||
        result.runtimeBindingId !== binding.runtimeBindingId ||
        result.abiDigest !== binding.abiDigest
      )
        throw Error('Binding methods changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return contractMethodRows(result.definitions, binding.abiArtifactId, [])
        .map((row) => row.method)
        .filter((row): row is NonNullable<typeof row> => !!row);
    },
  });
  return {
    input,
    setInput,
    search,
    invalidAddress,
    bindings,
    selected,
    suggested,
    binding,
    suggestion,
    selectedUnavailable: !listedSelected && selected.isError,
    suggestedUnavailable: !listedSuggested && suggested.isError,
    abi,
  };
}

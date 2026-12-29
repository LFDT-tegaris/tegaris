'use client';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import {
  contractCatalogueDetail,
  contractCataloguePage,
  contractRecordId,
} from './workbench-shared/lib/contract-catalogue';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';

/** Asset names support prefix search; ABI search is an exact digest in the existing owner. */
export function useContractOptions(
  actor: SimulationActor,
  enabled: boolean,
  selectedAsset: string,
  selectedAbi: string,
) {
  const [assetInput, setAssetInput] = useState('');
  const [abiInput, setAbiInput] = useState('');
  const [assetSearch, setAssetSearch] = useState('');
  const [abiSearch, setAbiSearch] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => {
      setAssetSearch(assetInput.trim());
      setAbiSearch(abiInput.trim());
    }, 250);
    return () => clearTimeout(timer);
  }, [assetInput, abiInput]);
  const invalidAbi = !!abiSearch && !/^sha256:[0-9a-f]{64}$/u.test(abiSearch);
  async function page(category: 'assets' | 'abis', search: string, signal: AbortSignal) {
    const query = new URLSearchParams({
      category,
      ...(category === 'abis' ? { view: 'summary' } : {}),
      limit: '10',
      ...(search
        ? {
            field: category === 'assets' ? 'displayName' : 'abiDigest',
            value: search,
          }
        : {}),
    });
    const response = await fetch(`/api/v1/ui/contract-catalogue?${query}`, {
      cache: 'no-store',
      signal,
    });
    const value = contractCataloguePage.parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(value.actor, actor) ||
      value.items.some((item) => item.category !== category)
    )
      throw Error('Contract catalogue context changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return value;
  }
  const scope = [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const assets = useQuery({
    queryKey: ['contract-options', ...scope, 'assets', assetSearch],
    enabled,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => page('assets', assetSearch, signal),
  });
  const abis = useQuery({
    queryKey: ['contract-options', ...scope, 'abis', abiSearch],
    enabled: enabled && !invalidAbi,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => page('abis', abiSearch, signal),
  });
  async function detail(category: 'assets' | 'abis', id: string, signal: AbortSignal) {
    const query = new URLSearchParams({ category, id });
    const response = await fetch(`/api/v1/ui/contract-catalogue?${query}`, {
      cache: 'no-store',
      signal,
    });
    const value = contractCatalogueDetail.parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(value.actor, actor) ||
      value.item.category !== category ||
      contractRecordId(value.item) !== id
    )
      throw Error('Contract selection changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return value.item;
  }
  const listedAsset = assets.data?.items.find((item) => contractRecordId(item) === selectedAsset);
  const listedAbi = abis.data?.items.find((item) => contractRecordId(item) === selectedAbi);
  const assetDetail = useQuery({
    queryKey: ['contract-option', ...scope, 'assets', selectedAsset],
    enabled: enabled && !!selectedAsset && !assets.isPending && !listedAsset,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => detail('assets', selectedAsset, signal),
  });
  const abiDetail = useQuery({
    queryKey: ['contract-option', ...scope, 'abis', selectedAbi],
    enabled: enabled && !!selectedAbi && !abis.isPending && !listedAbi,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => detail('abis', selectedAbi, signal),
  });
  return {
    assets,
    abis,
    assetInput,
    setAssetInput,
    abiInput,
    setAbiInput,
    assetSearch,
    abiSearch,
    invalidAbi,
    selectedAsset: listedAsset ?? assetDetail.data,
    selectedAbi: listedAbi ?? abiDetail.data,
    assetDetail,
    abiDetail,
  };
}

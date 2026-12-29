'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import type { actorKey } from '../../components/session';
import { walletAdminRequestQuery, explorerWorkbenchQuery } from './wallet-admin-cache';
import {
  dismissWalletAdminRequest,
  readWalletAdminRequests,
  WalletAdminRequestsError,
} from './wallet-admin-requests-client';
import { useExplorerRequestSignal } from './use-explorer-request-signal';

const requestFreshnessMs = 5000;
const losesAccess = (error: unknown) =>
  error instanceof WalletAdminRequestsError && error.lostAccess;

export function useWalletAdminRequests(context: ReturnType<typeof actorKey>) {
  const key = walletAdminRequestQuery(context);
  const queryClient = useQueryClient();
  const [cursor, setCursor] = useState<string>();
  const [ended, setEnded] = useState(false);
  const signal = useExplorerRequestSignal(ended);
  const page = useQuery({
    queryKey: [...key, cursor ?? null],
    enabled: !ended,
    queryFn: ({ signal }) => readWalletAdminRequests(cursor, signal),
    staleTime: requestFreshnessMs,
    gcTime: requestFreshnessMs,
    retry: false,
    refetchOnWindowFocus: false,
  });
  const dismiss = useMutation({
    gcTime: 0,
    mutationFn: (requestId: string) => dismissWalletAdminRequest(requestId, signal()),
    onSuccess: () => {
      setCursor(undefined);
      return queryClient.invalidateQueries({ queryKey: key });
    },
  });
  const blocked = ended || losesAccess(page.error) || losesAccess(dismiss.error);
  const scopeKey = JSON.stringify(context);
  useEffect(() => {
    if (!blocked) return;
    setEnded(true);
    const filters = { queryKey: explorerWorkbenchQuery(JSON.parse(scopeKey)) };
    void queryClient.cancelQueries(filters);
    queryClient.removeQueries(filters);
  }, [blocked, queryClient, scopeKey]);
  return {
    data: blocked || page.isError ? undefined : page.data,
    page,
    dismiss,
    cursor,
    setCursor,
    blocked,
  };
}

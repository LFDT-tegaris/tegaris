'use client';

import { useQueryClient } from '@tanstack/react-query';
import { useEffect } from 'react';
import type { actorKey } from '../../components/session';

type WorkbenchActor = ReturnType<typeof actorKey>;

export const explorerWorkbenchQuery = (actor: WorkbenchActor) =>
  ['privacy-explorer', 'workbench', ...actor] as const;

export const walletAdminRequestQuery = (actor: WorkbenchActor) =>
  [...explorerWorkbenchQuery(actor), 'admin-wallet-requests'] as const;

export function useExplorerWorkbenchScope(actor: WorkbenchActor) {
  const queryClient = useQueryClient();
  const scopeKey = JSON.stringify(actor);
  useEffect(() => {
    const filters = { queryKey: explorerWorkbenchQuery(JSON.parse(scopeKey) as WorkbenchActor) };
    return () => {
      void queryClient.cancelQueries(filters);
      queryClient.removeQueries(filters);
    };
  }, [queryClient, scopeKey]);
}

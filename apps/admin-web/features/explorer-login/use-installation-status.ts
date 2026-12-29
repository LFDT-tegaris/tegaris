'use client';

import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import type { actorKey } from '../../components/session';
import { explorerWorkbenchQuery } from './wallet-admin-cache';
import { installationStatus, installationStatusPath } from './installation-status-contract';

const freshnessMs = 5000;

export function useInstallationStatus(context: ReturnType<typeof actorKey>, open: boolean) {
  const query = useQuery({
    queryKey: [...explorerWorkbenchQuery(context), 'installation-status'],
    enabled: open,
    retry: false,
    staleTime: freshnessMs,
    gcTime: freshnessMs,
    queryFn: async ({ signal }) => {
      const response = await fetch(installationStatusPath, { cache: 'no-store', signal });
      if (!response.ok) throw Error('Explorer installation status is unavailable.');
      return installationStatus.parse(await response.json());
    },
  });
  const until = query.data?.applied?.valid_until_ms;
  const [expiredAt, setExpiredAt] = useState<number>();
  useEffect(() => {
    if (until === undefined) return;
    const timer = window.setTimeout(() => setExpiredAt(until), Math.max(0, until - Date.now()));
    return () => window.clearTimeout(timer);
  }, [until]);
  return { query, stale: until !== undefined && (expiredAt === until || Date.now() >= until) };
}

'use client';

import { QueryClient, QueryClientProvider, useQueryClient } from '@tanstack/react-query';
import { createContext, useContext, useEffect, useMemo, type PropsWithChildren } from 'react';

import type { UiEvent } from './contracts';

interface UiRuntime {
  readonly handleEvent: (event: UiEvent) => void;
  readonly resetProtectedState: () => void;
}

const UiRuntimeContext = createContext<UiRuntime | undefined>(undefined);

function createClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, staleTime: 0 },
      mutations: { retry: false },
    },
  });
}

function RuntimeOwner({
  children,
  eventsEnabled,
  subscribeToEvents,
}: PropsWithChildren<{ eventsEnabled: boolean; subscribeToEvents: boolean }>) {
  const queryClient = useQueryClient();
  const resetProtectedState = () => queryClient.clear();
  const handleEvent = (event: UiEvent) => {
    if (event.type === 'context-changed' || event.type === 'module-removed') {
      resetProtectedState();
      return;
    }
    void queryClient.invalidateQueries({ queryKey: ['ui-process', event.routeId] });
  };

  useEffect(() => {
    if (!eventsEnabled) {
      queryClient.clear();
      return;
    }
    if (!subscribeToEvents) return;
    const source = new EventSource('/api/v1/ui/events', { withCredentials: true });
    source.onmessage = (message) => {
      try {
        const event = JSON.parse(message.data) as UiEvent;
        if (
          event.type === 'snapshot-invalidated' ||
          event.type === 'context-changed' ||
          event.type === 'module-removed'
        ) {
          handleEvent(event);
        }
      } catch {
        // Unrecognized events are deliberately ignored; they cannot grant state or authority.
      }
    };
    return () => source.close();
  }, [eventsEnabled, subscribeToEvents, queryClient]);

  const runtime = useMemo<UiRuntime>(() => ({ handleEvent, resetProtectedState }), [queryClient]);
  return <UiRuntimeContext.Provider value={runtime}>{children}</UiRuntimeContext.Provider>;
}

export function UiRuntimeProvider({
  children,
  eventsEnabled = true,
  subscribeToEvents = true,
  resetKey = 0,
}: PropsWithChildren<{ eventsEnabled?: boolean; subscribeToEvents?: boolean; resetKey?: number }>) {
  const queryClient = useMemo(createClient, [resetKey]);
  useEffect(() => () => queryClient.clear(), [queryClient]);
  return (
    <QueryClientProvider client={queryClient}>
      <RuntimeOwner eventsEnabled={eventsEnabled} subscribeToEvents={subscribeToEvents}>
        {children}
      </RuntimeOwner>
    </QueryClientProvider>
  );
}

export function useUiRuntime(): UiRuntime {
  const runtime = useContext(UiRuntimeContext);
  if (!runtime) {
    throw new Error('useUiRuntime must be used inside UiRuntimeProvider.');
  }
  return runtime;
}

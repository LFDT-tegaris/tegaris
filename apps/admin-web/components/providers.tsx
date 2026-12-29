'use client';
import { ChakraProvider, createSystem, defaultConfig, defineConfig } from '@chakra-ui/react';
import { checkboxAnatomy } from '@chakra-ui/react/anatomy';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { consumeLocalSignal } from '../lib/session-sync';
import { AppearanceProvider } from './theme-provider';

const system = createSystem(
  defaultConfig,
  defineConfig({
    theme: {
      recipes: { button: { base: { colorPalette: 'tegaris' } } },
      slotRecipes: {
        checkbox: { slots: checkboxAnatomy.keys(), base: { control: { borderRadius: '3px' } } },
      },
      semanticTokens: {
        colors: {
          tegaris: {
            solid: { value: 'var(--ui-button-bg)' },
            contrast: { value: '#ffffff' },
            fg: { value: 'var(--ui-link)' },
            muted: { value: 'var(--ui-subtle)' },
            subtle: { value: 'var(--ui-subtle)' },
            emphasized: { value: 'var(--ui-border)' },
            focusRing: { value: 'var(--ui-link)' },
          },
          ui: {
            bg: { value: 'var(--ui-bg)' },
            surface: { value: 'var(--ui-surface)' },
            subtle: { value: 'var(--ui-subtle)' },
            text: { value: 'var(--ui-text)' },
            muted: { value: 'var(--ui-muted)' },
            link: { value: 'var(--ui-link)' },
            border: { value: 'var(--ui-border)' },
          },
        },
      },
    },
  }),
);

function SessionChangeListener({ client }: { client: QueryClient }) {
  useEffect(() => {
    const refresh = () => {
      const other = {
        predicate: (query: { queryKey: readonly unknown[] }) => query.queryKey[0] !== 'session',
      };
      void client.resetQueries({ queryKey: ['session'], exact: true });
      void client.cancelQueries(other);
      client.removeQueries(other);
    };
    let channel: BroadcastChannel | undefined;
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        channel = new BroadcastChannel('openpc-session-change');
        channel.onmessage = (event) => {
          if (event.data === 'changed' && !consumeLocalSignal()) refresh();
        };
      }
    } catch {
      // Storage events and focus revalidation remain available.
    }
    const onStorage = (event: StorageEvent) => {
      if (event.key === 'openpc:session-change') refresh();
    };
    window.addEventListener('storage', onStorage);
    return () => {
      channel?.close();
      window.removeEventListener('storage', onStorage);
    };
  }, [client]);
  return null;
}
export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { retry: false, refetchOnWindowFocus: true },
        },
      }),
  );
  return (
    <ChakraProvider value={system}>
      <QueryClientProvider client={client}>
        <AppearanceProvider>
          <SessionChangeListener client={client} />
          {children}
        </AppearanceProvider>
      </QueryClientProvider>
    </ChakraProvider>
  );
}

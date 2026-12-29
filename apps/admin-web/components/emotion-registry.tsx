'use client';

import createCache from '@emotion/cache';
import { CacheProvider } from '@emotion/react';
import { useServerInsertedHTML } from 'next/navigation';
import { useState, type ReactNode } from 'react';

// Keep Emotion styles in the server stream before a Suspense boundary hydrates.
// https://chakra-ui.com/docs/get-started/frameworks/next-app#stream-through-suspense-optional
export function EmotionRegistry({ children, nonce }: { children: ReactNode; nonce?: string }) {
  const [{ cache, flush }] = useState(() => {
    const cache = createCache({ key: 'css', nonce });
    cache.compat = true;
    const insert = cache.insert;
    let inserted: string[] = [];
    cache.insert = (...args) => {
      const serialized = args[1];
      if (cache.inserted[serialized.name] === undefined) inserted.push(serialized.name);
      return insert(...args);
    };
    return {
      cache,
      flush: () => {
        const names = inserted;
        inserted = [];
        return names;
      },
    };
  });
  useServerInsertedHTML(() => {
    const names = flush();
    if (!names.length) return null;
    return (
      <style
        nonce={nonce}
        data-emotion={`${cache.key} ${names.join(' ')}`}
        dangerouslySetInnerHTML={{ __html: names.map((name) => cache.inserted[name]).join('') }}
      />
    );
  });
  return <CacheProvider value={cache}>{children}</CacheProvider>;
}

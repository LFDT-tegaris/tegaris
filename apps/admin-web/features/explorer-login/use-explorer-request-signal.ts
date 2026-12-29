'use client';

import { useEffect, useRef } from 'react';

/** A panel cannot submit a pending result after its authorization scope ends. */
export function useExplorerRequestSignal(blocked: boolean) {
  const request = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    if (blocked) return;
    const controller = new AbortController();
    request.current = controller;
    return () => {
      controller.abort();
      request.current = undefined;
    };
  }, [blocked]);
  return () => {
    if (!request.current) throw Error('This view is no longer available.');
    return request.current.signal;
  };
}

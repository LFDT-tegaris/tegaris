/** Presentation freshness only; commands always use current owner authorization. */
export const eventReadCachePolicy = {
  staleTime: 30_000,
  gcTime: 30_000,
  retry: false,
  refetchOnWindowFocus: false,
  refetchOnReconnect: false,
} as const;

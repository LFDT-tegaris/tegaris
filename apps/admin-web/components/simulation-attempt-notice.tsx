'use client';
import { Box, Text } from '@chakra-ui/react';
import { useCallback, useEffect, useState } from 'react';
import { z } from 'zod';
import { CopyValue } from './copy-value';

const references = z.object({
  requestId: z.uuidv7().optional(),
  correlation: z.uuidv7().optional(),
});
type Attempt = {
  checked: boolean;
  blocked: boolean;
  storageUnavailable: boolean;
  requestId?: string;
  correlation?: string;
};
const pending: Attempt = { checked: false, blocked: true, storageUnavailable: false };

/** Preserve any shared simulation original, including unreadable or earlier-session records. */
export function useSimulationAttempt(key: string) {
  const [attempt, setAttempt] = useState<Attempt>(pending);
  const refresh = useCallback(() => {
    if (!key) {
      setAttempt(pending);
      return;
    }
    try {
      const saved = localStorage.getItem(key);
      if (saved === null) {
        setAttempt({ checked: true, blocked: false, storageUnavailable: false });
        return;
      }
      let ids: z.infer<typeof references> = {};
      try {
        const parsed = references.safeParse(JSON.parse(saved));
        if (parsed.success) ids = parsed.data;
      } catch {
        // Unreadable originals still block a replacement and are never changed here.
      }
      setAttempt({ checked: true, blocked: true, storageUnavailable: false, ...ids });
    } catch {
      setAttempt({ checked: true, blocked: true, storageUnavailable: true });
    }
  }, [key]);
  useEffect(() => {
    refresh();
    const changed = (event: StorageEvent) => {
      if (event.key === key || event.key === null) refresh();
    };
    window.addEventListener('storage', changed);
    return () => window.removeEventListener('storage', changed);
  }, [key, refresh]);
  return { ...attempt, refresh };
}

export function SimulationAttemptNotice({ attempt }: { attempt: Attempt }) {
  if (!attempt.checked || !attempt.blocked) return null;
  return (
    <Box
      role="status"
      className="mt-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
    >
      <Text>
        {attempt.storageUnavailable
          ? 'Saved simulation attempts could not be checked. Preserve existing work before continuing.'
          : 'A saved simulation attempt may have completed. Keep its original and reconcile it before another simulation.'}
      </Text>
      {attempt.requestId && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span>Request ID</span>
          <CopyValue value={attempt.requestId} label="original request ID" />
        </div>
      )}
      {attempt.correlation && (
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <span>Correlation ID</span>
          <CopyValue value={attempt.correlation} label="original correlation ID" />
        </div>
      )}
    </Box>
  );
}

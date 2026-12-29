'use client';
import { usePathname } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, type ReactNode } from 'react';
import { PlatformParticipants } from './platform-participants';
import { actorKey, useSession } from './session';

export function PlatformParticipantLayout({ id, children }: { id: string; children: ReactNode }) {
  const path = usePathname();
  const base = `/platform/participants/${id}`;
  const isTab = [
    base,
    `${base}/authority`,
    `${base}/authority/reviews`,
    `${base}/invitation`,
  ].includes(path);
  const previous = useRef({ id, isTab });
  const client = useQueryClient();
  const session = useSession();
  useEffect(() => {
    if (previous.current.id === id && !previous.current.isTab && isTab) {
      void client.invalidateQueries({
        queryKey: ['platform-authority', ...actorKey(session.data), session.data?.role, id],
      });
    }
    previous.current = { id, isTab };
  }, [client, id, isTab, session.data]);
  if (!isTab) return children;
  return <PlatformParticipants id={id}>{children}</PlatformParticipants>;
}

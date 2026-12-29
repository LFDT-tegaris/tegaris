'use client';

import { millisecondsPerSecond } from './contract';
import { useEffect, useState } from 'react';
import { useExplorerRequestSignal } from './use-explorer-request-signal';
import { changeWalletInvitation } from './wallet-admin-invitation-client';
import { WalletAdminRequestsError } from './wallet-admin-requests-client';

// The returned URL contains a one-time secret. Keep it out of the query and mutation caches.
export function useWalletAdminInvitation(bindingId: string) {
  const [link, setLink] = useState<Awaited<ReturnType<typeof changeWalletInvitation>>>();
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<string>();
  const [cancelled, setCancelled] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const requestSignal = useExplorerRequestSignal(blocked);

  useEffect(() => {
    if (!link) return;
    const expire = () => setLink(undefined);
    const timeLeft = link.expires_at * millisecondsPerSecond - Date.now();
    const timer = window.setTimeout(expire, Math.max(0, timeLeft));
    window.addEventListener('pagehide', expire);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('pagehide', expire);
    };
  }, [link]);

  async function change(invitationId?: string) {
    if (pending || blocked) return;
    const signal = requestSignal();
    setPending(true);
    setCancelled(false);
    setProblem(undefined);
    if (!invitationId) setLink(undefined);
    try {
      const result = await changeWalletInvitation(bindingId, invitationId, signal);
      if (signal.aborted) return;
      if (result && result.expires_at * millisecondsPerSecond <= Date.now())
        throw Error('Expired invitation');
      setLink(result);
      setCancelled(Boolean(invitationId));
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof WalletAdminRequestsError && error.lostAccess) {
        setLink(undefined);
        setBlocked(true);
      }
      setProblem(
        error instanceof WalletAdminRequestsError
          ? error.message
          : 'Wallet invitation temporarily unavailable.',
      );
    } finally {
      if (!signal.aborted) setPending(false);
    }
  }

  return { link, pending, problem, cancelled, blocked, change };
}

'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useState } from 'react';
import { flowCustody } from './contract';
import {
  challengeWalletInvitation,
  ExplorerInviteDenied,
  readWalletInvitation,
  startWalletInvitation,
  verifyWalletInvitation,
} from './invite-client';
import { useExplorerRequestSignal } from './use-explorer-request-signal';
import { signExplorerWalletChallenge } from './wallet-signature';

export function useWalletInvitation(mayVerify: boolean) {
  const [entry, setEntry] = useState<{ token?: string }>();
  const [ended, setEnded] = useState(false);
  const scope = useId();
  const queryClient = useQueryClient();
  const signal = useExplorerRequestSignal(ended);
  useEffect(() => {
    const token = window.location.hash.slice(1);
    if (token) {
      window.history.replaceState(window.history.state, '', window.location.pathname);
      const parsed = flowCustody.safeParse(token);
      setEntry({ token: parsed.success ? parsed.data : '' });
    } else {
      setEntry((previous) => previous ?? {});
    }
  }, []);

  const key = ['privacy-explorer', 'wallet-invitation', scope] as const;
  const status = useQuery({
    queryKey: key,
    enabled: !ended && entry !== undefined && entry.token === undefined && mayVerify,
    queryFn: ({ signal }) => readWalletInvitation(signal),
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: 0,
    gcTime: 0,
  });
  const start = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      if (!entry?.token) throw Error('This wallet invitation is unavailable.');
      const active = signal();
      const destination = await startWalletInvitation(entry.token, active);
      active.throwIfAborted();
      window.location.assign(destination);
    },
  });
  const verification = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      const wallet = status.data;
      if (!mayVerify || !wallet) throw Error('This wallet invitation is unavailable.');
      const active = signal();
      const { challenge, signature } = await signExplorerWalletChallenge(wallet.address, () =>
        challengeWalletInvitation(wallet.csrf_token, active),
      );
      return verifyWalletInvitation(
        {
          csrf_token: wallet.csrf_token,
          challenge_id: challenge.challenge_id,
          signature,
        },
        active,
      );
    },
  });
  const denied = [status.error, verification.error, start.error].some(
    (error) => error instanceof ExplorerInviteDenied,
  );
  useEffect(() => {
    if (!denied && !verification.isSuccess) return;
    setEnded(true);
    const filters = { queryKey: ['privacy-explorer', 'wallet-invitation', scope], exact: true };
    void queryClient.cancelQueries(filters);
    queryClient.removeQueries(filters);
  }, [denied, queryClient, scope, verification.isSuccess]);
  return {
    entry,
    status,
    start,
    verification,
    canStart: !denied && !ended,
    wallet: !mayVerify || denied || ended || status.isError ? undefined : status.data,
  };
}

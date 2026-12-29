'use client';

import { millisecondsPerSecond } from './contract';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useState } from 'react';
import {
  explorerWalletOperation as operation,
  ExplorerWalletStep,
  walletChallengeReply,
  walletRequestReply,
  walletStatusReply,
  walletVerifyReply,
} from './wallet-contract';
import { signExplorerWalletChallenge } from './wallet-signature';
import { useExplorerRequestSignal } from './use-explorer-request-signal';
import { requestWalletSetup, terminalWalletError, WalletSetupError } from './wallet-setup-client';

export type WalletSetupFlow = { flow_id: string; csrf_token: string; expires_at: number };
const pendingRefreshMs = 5000;

export function useWalletSetup({ flow_id, csrf_token, expires_at }: WalletSetupFlow) {
  const queryClient = useQueryClient();
  const scope = useId();
  const key = ['privacy-explorer', 'wallet-status', scope] as const;
  const expiresAt = expires_at * millisecondsPerSecond;
  const [expired, setExpired] = useState(() => Date.now() >= expiresAt);
  const [ended, setEnded] = useState(false);
  const writeSignal = useExplorerRequestSignal(expired || ended);
  const input = { flow_id, csrf_token };
  useEffect(() => {
    const timer = window.setTimeout(() => setExpired(true), Math.max(0, expiresAt - Date.now()));
    return () => window.clearTimeout(timer);
  }, [expiresAt]);

  const status = useQuery({
    queryKey: key,
    enabled: !expired && !ended,
    queryFn: ({ signal }) => requestWalletSetup(operation.Status, input, walletStatusReply, signal),
    retry: false,
    staleTime: 0,
    gcTime: 0,
    refetchInterval: ({ state }) =>
      !expired &&
      !ended &&
      Date.now() < expiresAt &&
      state.status === 'success' &&
      state.data?.status === ExplorerWalletStep.Pending
        ? pendingRefreshMs
        : false,
  });
  const requested = useMutation({
    gcTime: 0,
    mutationFn: (address: string) =>
      requestWalletSetup(
        operation.Request,
        { ...input, address },
        walletRequestReply,
        writeSignal(),
      ),
    // An approval can overtake the request. Read the current step without resubmitting it.
    onSettled: (_, error) => {
      if (!terminalWalletError(error))
        return queryClient.invalidateQueries({ queryKey: key, exact: true });
    },
  });
  const verified = useMutation({
    gcTime: 0,
    mutationFn: async (wallet: { binding_id: string; address: string }) => {
      const signal = writeSignal();
      const { challenge, signature } = await signExplorerWalletChallenge(wallet.address, () =>
        requestWalletSetup(
          operation.Challenge,
          { ...input, binding_id: wallet.binding_id },
          walletChallengeReply,
          signal,
        ),
      );
      return requestWalletSetup(
        operation.Verify,
        {
          ...input,
          challenge_id: challenge.challenge_id,
          signature,
        },
        walletVerifyReply,
        signal,
      );
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: key, exact: true }),
  });
  const issue =
    (status.data?.status === ExplorerWalletStep.Request ? requested.error : undefined) ??
    verified.error ??
    status.error;
  const rejected = [status.error, requested.error, verified.error].some(terminalWalletError);
  const blocked = expired || ended || rejected;
  useEffect(() => {
    if (!blocked) return;
    setEnded(true);
    const filters = { queryKey: ['privacy-explorer', 'wallet-status', scope], exact: true };
    void queryClient.cancelQueries(filters);
    queryClient.removeQueries(filters);
  }, [blocked, queryClient, scope]);

  return {
    status,
    requested,
    verified,
    issue: expired
      ? new WalletSetupError(true, 'This sign-in has expired. Start again in OpenOS.')
      : issue,
    visible: blocked || status.isError ? undefined : status.data,
    canRetry: !blocked && status.isError,
  };
}

import type { z } from 'zod';
import { explorerWalletOperation, explorerWalletPath } from './wallet-contract';

const WalletHttpStatus = {
  Unauthorized: 401,
  Forbidden: 403,
  Invalid: 400,
  Conflict: 409,
} as const;

export class WalletSetupError extends Error {
  constructor(
    readonly terminal: boolean,
    message: string,
  ) {
    super(message);
  }
}

export const terminalWalletError = (error: unknown) =>
  error instanceof WalletSetupError && error.terminal;

export async function requestWalletSetup<Output>(
  action: (typeof explorerWalletOperation)[keyof typeof explorerWalletOperation],
  input: Record<string, unknown>,
  schema: z.ZodType<Output>,
  signal: AbortSignal,
): Promise<Output> {
  signal.throwIfAborted();
  const response = await fetch(`${explorerWalletPath}/${action}`, {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
    signal,
  });
  if (
    response.status === WalletHttpStatus.Unauthorized ||
    response.status === WalletHttpStatus.Forbidden ||
    response.status === WalletHttpStatus.Invalid
  )
    throw new WalletSetupError(true, 'This sign-in is no longer available. Start again in OpenOS.');
  if (response.status === WalletHttpStatus.Conflict)
    throw new WalletSetupError(false, 'The wallet verification expired or changed. Try again.');
  if (!response.ok)
    throw new WalletSetupError(false, 'Wallet setup could not be completed. Try again.');
  const parsed = schema.safeParse(await response.json());
  if (!parsed.success) throw new WalletSetupError(true, 'This wallet setup could not be verified.');
  return parsed.data;
}

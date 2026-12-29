type EvmWallet = { request(input: { method: string; params?: unknown[] }): Promise<unknown> };

const WalletMethod = {
  RequestAccounts: 'eth_requestAccounts',
  SignMessage: 'personal_sign',
} as const;

export async function signExplorerWalletChallenge<Challenge extends { message: string }>(
  address: string,
  issue: () => Promise<Challenge>,
) {
  const connection = (window as Window & { ethereum?: EvmWallet }).ethereum;
  if (!connection) throw Error('Open a browser with your wallet connected.');
  const accounts = await connection.request({ method: WalletMethod.RequestAccounts });
  if (
    !Array.isArray(accounts) ||
    !accounts.some((entry) => typeof entry === 'string' && entry.toLowerCase() === address)
  ) {
    throw Error('Connect the approved wallet before signing.');
  }
  const challenge = await issue();
  const message =
    '0x' +
    Array.from(new TextEncoder().encode(challenge.message), (byte) =>
      byte.toString(16).padStart(2, '0'),
    ).join('');
  const signature = await connection.request({
    method: WalletMethod.SignMessage,
    params: [message, address],
  });
  if (typeof signature !== 'string') throw Error('The wallet did not return a signature.');
  return { challenge, signature: signature.toLowerCase() };
}

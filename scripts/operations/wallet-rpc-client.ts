import { createHash, randomBytes } from 'node:crypto';
import { z } from 'zod';
import {
  walletRpcAudience,
  walletRpcChallengeMessage,
  walletRpcChallengeSchema,
  walletRpcChallengeRequest,
  walletRpcRequestMessage,
  walletRpcProtocol,
  type WalletRpcRequestProof,
} from '../../packages/security-kernel/src/wallet-rpc.js';

const challengeResponse = z.object({
  challenge: walletRpcChallengeSchema,
  message: z.string().max(16384),
  signature: z.literal('EIP191_PERSONAL_SIGN'),
  requestProofMaximumMs: z.number().safe().int().positive(),
  permissionEffect: z.literal('NONE'),
});
const leaseResponse = z.object({
  leaseId: z.uuidv7(),
  token: z.string().min(1).max(8192),
  tokenType: z.literal('Bearer'),
  audience: z.string(),
  issuedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
  requestProofMaximumMs: z.number().safe().int().positive(),
  authority: z.literal('AUTHENTICATION_ONLY'),
  targetState: z.literal('PUBLICATION_PENDING_INSTALLATION'),
});
type Lease = z.infer<typeof leaseResponse>;
type Scope = z.infer<typeof walletRpcChallengeRequest>;

/** Canonical JSON for the actual supported RPC scalar domain. Reject values
 * which could serialize differently in Node and the native strict decoder. */
function requestBytes(value: unknown): string {
  function canonical(item: unknown, depth: number): string {
    if (depth > 32) throw new Error('RPC request nesting rejected');
    if (item === null || typeof item === 'string' || typeof item === 'boolean')
      return JSON.stringify(item);
    if (typeof item === 'number' && Number.isSafeInteger(item) && !Object.is(item, -0))
      return JSON.stringify(item);
    if (Array.isArray(item))
      return '[' + item.map((entry) => canonical(entry, depth + 1)).join(',') + ']';
    if (
      item &&
      typeof item === 'object' &&
      (Object.getPrototypeOf(item) === Object.prototype || Object.getPrototypeOf(item) === null)
    ) {
      const source = item as Record<string, unknown>;
      const keys = Object.keys(source).sort();
      if (keys.some((key) => !/^[\x20-\x7e]+$/u.test(key)))
        throw new Error('RPC object key rejected');
      return (
        '{' +
        keys.map((key) => JSON.stringify(key) + ':' + canonical(source[key], depth + 1)).join(',') +
        '}'
      );
    }
    throw new Error('RPC request scalar rejected');
  }
  return canonical(value, 0);
}

export interface WalletRpcClientOptions {
  readonly identityUrl: string;
  readonly rpcUrl: string;
  readonly scope: Scope;
  /** Caller-owned signing port. This helper never imports a key into Tegaris. */
  readonly signMessage: (message: string, walletAddress: string) => Promise<string>;
  /** Resolve only after the exact new lease is effective at this target. */
  readonly waitForInstallation?: (input: {
    readonly scope: Scope;
    readonly leaseId: string;
    readonly expiresAt: string;
  }) => Promise<void>;
  readonly fetch?: typeof fetch;
}

/** Refresh sender proof for each request. An expired lease can be replaced
 * before dispatch when the caller supplies an installation verifier. */
export class WalletRpcClient {
  private lease: Lease | undefined;
  private walletAddress: string | undefined;
  private readonly send: typeof fetch;
  private readonly scope: Scope;
  private pendingRenewal: string | undefined;
  private renewal: Promise<void> | undefined;
  private issuanceUncertain = false;
  constructor(private readonly options: WalletRpcClientOptions) {
    this.scope = walletRpcChallengeRequest.parse(options.scope);
    this.send = options.fetch ?? fetch;
    for (const input of [options.identityUrl, options.rpcUrl]) {
      const url = new URL(input);
      if (
        url.username ||
        url.password ||
        url.search ||
        url.hash ||
        (url.protocol !== 'https:' &&
          !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)))
      )
        throw new Error('Wallet RPC endpoint rejected');
    }
  }
  async connect() {
    if (this.issuanceUncertain)
      throw new Error('Original wallet lease issuance requires reconciliation');
    if (this.renewal || this.pendingRenewal)
      throw new Error('Wallet lease renewal is awaiting installation');
    return this.issueLease();
  }

  private async issueLease() {
    const response = await this.send(
      new URL('/v1/identity/wallet-rpc/challenges', this.options.identityUrl),
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(this.scope),
        redirect: 'error',
      },
    );
    if (!response.ok) throw new Error(`Wallet challenge unavailable (${response.status})`);
    const prepared = challengeResponse.parse(await response.json());
    const c = prepared.challenge;
    if (
      Object.keys(this.scope).some(
        (key) => c[key as keyof typeof c] !== this.scope[key as keyof Scope],
      ) ||
      prepared.message !== walletRpcChallengeMessage(c)
    )
      throw new Error('Wallet challenge scope changed');
    const signature = await this.options.signMessage(prepared.message, c.walletAddress);
    this.issuanceUncertain = true;
    const issued = await this.send(
      new URL('/v1/identity/wallet-rpc/leases', this.options.identityUrl),
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        redirect: 'error',
        body: JSON.stringify({
          participantId: c.participantId,
          privacyDomainId: c.privacyDomainId,
          targetRuntimeId: c.targetRuntimeId,
          challengeId: c.challengeId,
          signature,
        }),
      },
    ).catch(() => {
      this.issuanceUncertain = true;
      throw new Error('Original wallet lease issuance requires reconciliation');
    });
    if (!issued.ok) {
      this.issuanceUncertain = true;
      throw new Error(`Wallet lease issuance requires reconciliation (${issued.status})`);
    }
    const lease = leaseResponse.parse(await issued.json());
    if (
      lease.audience !== walletRpcAudience(this.scope.targetRuntimeId) ||
      Date.parse(lease.expiresAt) <= Date.now()
    )
      throw new Error('Wallet lease scope or expiry rejected');
    this.issuanceUncertain = false;
    this.lease = lease;
    this.walletAddress = c.walletAddress;
    return {
      leaseId: lease.leaseId,
      audience: lease.audience,
      issuedAt: lease.issuedAt,
      expiresAt: lease.expiresAt,
      targetState: lease.targetState,
    };
  }

  private async renewForRequest() {
    if (this.renewal) return this.renewal;
    if (this.issuanceUncertain)
      throw new Error('Original wallet lease issuance requires reconciliation');
    const wait = this.options.waitForInstallation;
    if (!wait) throw new Error('An unexpired wallet RPC lease is required');
    const operation = (async () => {
      if (!this.lease || Date.parse(this.lease.expiresAt) <= Date.now()) {
        const issued = await this.issueLease();
        this.pendingRenewal = issued.leaseId;
      }
      const lease = this.lease;
      if (!lease || this.pendingRenewal !== lease.leaseId)
        throw new Error('Wallet lease changed during renewal');
      await wait({ scope: { ...this.scope }, leaseId: lease.leaseId, expiresAt: lease.expiresAt });
      if (this.lease?.leaseId !== lease.leaseId || Date.parse(lease.expiresAt) <= Date.now())
        throw new Error('Renewed wallet lease changed or expired before installation');
      this.pendingRenewal = undefined;
    })();
    this.renewal = operation;
    try {
      await operation;
    } finally {
      if (this.renewal === operation) this.renewal = undefined;
    }
  }

  async request(request: {
    jsonrpc: '2.0';
    id: string | number;
    method: string;
    params: readonly unknown[];
  }) {
    if (this.renewal) await this.renewal;
    if (this.lease && (this.pendingRenewal || Date.parse(this.lease.expiresAt) <= Date.now()))
      await this.renewForRequest();
    const lease = this.lease;
    const now = Date.now();
    if (!lease || !this.walletAddress || Date.parse(lease.expiresAt) <= now)
      throw new Error('An unexpired wallet RPC lease is required');
    const body = requestBytes(request);
    const token = lease.token;
    const digest = (value: string) => createHash('sha256').update(value).digest('hex');
    const unsigned: Omit<WalletRpcRequestProof, 'signature'> = {
      participantId: this.scope.participantId,
      privacyDomainId: this.scope.privacyDomainId,
      targetRuntimeId: this.scope.targetRuntimeId,
      leaseId: lease.leaseId,
      audience: lease.audience,
      leaseDigest: digest(token),
      requestDigest: digest(body),
      nonce: randomBytes(32).toString('hex'),
      issuedAtMs: String(now),
      expiresAtMs: String(Math.min(now + lease.requestProofMaximumMs, Date.parse(lease.expiresAt))),
    };
    const signature = await this.options.signMessage(
      walletRpcRequestMessage(unsigned),
      this.walletAddress,
    );
    if (Date.now() >= Number(unsigned.expiresAtMs))
      throw new Error('Sender proof expired before transmission');
    const proof = { ...unsigned, signature };
    const response = await this.send(this.options.rpcUrl, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`,
        [walletRpcProtocol.proofHeader]: Buffer.from(JSON.stringify(proof)).toString('base64url'),
      },
      body,
    });
    // No automatic resend, replacement nonce or second lease on an uncertain
    // write. The original caller retains the transaction/request identity.
    return {
      status: response.status,
      body: (await response.json()) as unknown,
      leaseId: lease.leaseId,
    };
  }
}

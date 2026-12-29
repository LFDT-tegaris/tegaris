import type { Pool, PoolClient } from 'pg';
import { z } from 'zod';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { localOperationId } from '../domain/local-operation-id.js';
import { walletBindingAddressSchema } from '../domain/wallet-binding.js';
import { verifyExplorerWalletSignature } from '../domain/wallet-rpc-crypto.js';
import { explorerFlowDigest } from './flow-custody.js';
import { readExplorerConfirmationContext } from './flow-store.js';
import { explorerFlowAction } from './login-contract.js';
import type { ExplorerRegistration } from './registration.js';
import type { ExplorerTargetReadback, ObserveExplorerTarget } from './target-observation.js';
import {
  hasExplorerWalletRequest,
  readExplorerWalletBindings,
  requestExplorerWallet,
  type ScopedExplorerWalletOwner,
} from './wallet-access-store.js';
import {
  consumeExplorerWalletChallenge,
  issueExplorerWalletChallenge,
  readExplorerWalletChallenge,
} from './wallet-challenge-store.js';

export const ExplorerWalletStatus = {
  Request: 'request',
  Pending: 'pending',
  Verify: 'verify',
  Ready: 'ready',
} as const;

export const ExplorerWalletFailure = {
  Invalid: { status: 400, error: { code: 'invalid_request' } },
  Lost: { status: 401, error: { code: 'sign_in_required' } },
  Denied: { status: 403, error: { code: 'access_denied' } },
  RestartVerification: { status: 409, error: { code: 'restart_verification' } },
  Unavailable: { status: 503, error: { code: 'temporarily_unavailable' } },
} as const;

const walletRequest = explorerFlowAction.extend({ address: walletBindingAddressSchema });
const challengeRequest = explorerFlowAction.extend({ binding_id: z.uuidv7() });
const verifyRequest = explorerFlowAction.extend({
  challenge_id: z.uuidv7(),
  signature: z.string().regex(/^0x[0-9a-f]{130}$/u),
});

type WalletInput = z.infer<typeof explorerFlowAction>;
type SelectedContext = NonNullable<Awaited<ReturnType<typeof readExplorerConfirmationContext>>>;

export interface ExplorerWalletSetupOwner {
  readonly pool: Pool;
  readonly registration: ExplorerRegistration;
  readonly browserOrigin: string;
  readonly observe: ObserveExplorerTarget;
  readonly sealMessage: (challengeId: string, message: string) => Promise<Buffer>;
  readonly openMessage: (challengeId: string, sealed: Buffer) => Promise<string | undefined>;
  /** Must use the approved local installation and authentic target readback.
   * The call is local while the scoped transaction is open.
   */
  readonly readActiveSetup: (
    client: PoolClient,
    context: SelectedContext,
    observation: ExplorerTargetReadback | undefined,
  ) => Promise<
    | {
        readonly activeWallets: ReadonlyMap<string, string>;
      }
    | undefined
  >;
}

async function useWalletSetup<T>(
  setupOwner: ExplorerWalletSetupOwner,
  input: WalletInput,
  operation: (
    client: PoolClient,
    owner: ScopedExplorerWalletOwner,
    custody: { flowDigest: Buffer; flowExpiresAt: Date },
    activeWallets: ReadonlyMap<string, string>,
  ) => Promise<T>,
) {
  const browser = {
    flowDigest: explorerFlowDigest(input.flow_id),
    custodyDigest: explorerFlowDigest(input.custody),
    csrfDigest: explorerFlowDigest(input.csrf_token),
  };
  const { pool, registration } = setupOwner;
  const staged = await readExplorerConfirmationContext(
    pool,
    registration,
    browser,
    browser.csrfDigest,
  );
  const observation = staged ? await setupOwner.observe(registration, staged) : undefined;
  return runScopedTransaction(
    pool,
    { actionIntentId: onboardingActions.createSession },
    localOperationId,
    async (client, operationId) => {
      const selected = await readExplorerConfirmationContext(
        client,
        registration,
        browser,
        browser.csrfDigest,
      );
      if (!selected) return ExplorerWalletFailure.Lost;
      if (
        !registration.participants.some(
          (scope) =>
            scope.participant_id === selected.participant_id &&
            scope.privacy_domain_id === selected.privacy_domain_id &&
            scope.target_id === selected.target_id,
        )
      ) {
        return ExplorerWalletFailure.Lost;
      }
      await client.query(`select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true)`, [
        selected.participant_id,
        selected.privacy_domain_id,
        operationId,
        onboardingActions.createSession,
      ]);
      const active = await setupOwner.readActiveSetup(client, selected, observation);
      if (!active) return ExplorerWalletFailure.Unavailable;
      const owner: ScopedExplorerWalletOwner = {
        participantId: selected.participant_id,
        privacyDomainId: selected.privacy_domain_id,
        principalId: selected.principal_id,
        identitySubjectId: selected.identity_subject_id,
        chainId: registration.chain_id,
        installationBinding: selected.explorer_binding,
      };
      return operation(
        client,
        owner,
        { flowDigest: browser.flowDigest, flowExpiresAt: selected.expires_at },
        active.activeWallets,
      );
    },
  );
}

export async function explorerWalletStatus(setupOwner: ExplorerWalletSetupOwner, request: unknown) {
  const input = explorerFlowAction.safeParse(request);
  if (!input.success) return ExplorerWalletFailure.Invalid;
  return useWalletSetup(setupOwner, input.data, async (client, owner, _custody, active) => {
    const bindings = await readExplorerWalletBindings(client, owner);
    const wallets = bindings.map(({ binding_id, address, verified }) => ({
      binding_id,
      address,
      verified,
    }));
    const ready = bindings.some(
      (binding) => binding.verified && active.get(binding.binding_id) === binding.binding_epoch,
    );
    if (ready)
      return { status: 200, body: { status: ExplorerWalletStatus.Ready, wallets } } as const;
    if (bindings.some((binding) => !binding.verified)) {
      return { status: 200, body: { status: ExplorerWalletStatus.Verify, wallets } } as const;
    }
    const pending =
      wallets.some((wallet) => wallet.verified) || (await hasExplorerWalletRequest(client, owner));
    return {
      status: 200,
      body: {
        status: pending ? ExplorerWalletStatus.Pending : ExplorerWalletStatus.Request,
        wallets,
      },
    } as const;
  });
}

export async function explorerWalletRequest(
  setupOwner: ExplorerWalletSetupOwner,
  request: unknown,
) {
  const input = walletRequest.safeParse(request);
  if (!input.success) return ExplorerWalletFailure.Invalid;
  return useWalletSetup(setupOwner, input.data, async (client, owner) => {
    const id = await requestExplorerWallet(client, owner, input.data.address);
    return id
      ? ({ status: 202, body: { status: ExplorerWalletStatus.Pending, request_id: id } } as const)
      : ExplorerWalletFailure.RestartVerification;
  });
}

export async function explorerWalletChallenge(
  setupOwner: ExplorerWalletSetupOwner,
  request: unknown,
) {
  const input = challengeRequest.safeParse(request);
  if (!input.success) return ExplorerWalletFailure.Invalid;
  return useWalletSetup(setupOwner, input.data, async (client, owner, custody) => {
    const challenge = await issueExplorerWalletChallenge(client, owner, custody, {
      bindingId: input.data.binding_id,
      approvedBrowserOrigin: setupOwner.browserOrigin,
      sealMessage: setupOwner.sealMessage,
    });
    return challenge ? ({ status: 200, body: challenge } as const) : ExplorerWalletFailure.Denied;
  });
}

export async function explorerWalletVerify(setupOwner: ExplorerWalletSetupOwner, request: unknown) {
  const input = verifyRequest.safeParse(request);
  if (!input.success) return ExplorerWalletFailure.Invalid;
  const original = await useWalletSetup(setupOwner, input.data, async (client, owner, custody) => {
    const challenge = await readExplorerWalletChallenge(
      client,
      owner,
      custody,
      input.data.challenge_id,
    );
    return challenge ? { challenge } : ExplorerWalletFailure.RestartVerification;
  });
  if (!('challenge' in original)) return original;
  const { challenge } = original;
  const message = await setupOwner.openMessage(input.data.challenge_id, challenge.message_sealed);
  if (!message) return ExplorerWalletFailure.Unavailable;
  if (
    !verifyExplorerWalletSignature({
      message,
      signature: input.data.signature,
      walletAddress: challenge.wallet_address,
    })
  ) {
    return ExplorerWalletFailure.Denied;
  }
  return useWalletSetup(setupOwner, input.data, async (client, owner, custody, active) => {
    const consumed = await consumeExplorerWalletChallenge(client, owner, custody, {
      challengeId: input.data.challenge_id,
      binding: {
        address: challenge.wallet_address,
        bindingId: challenge.wallet_binding_id,
        epoch: challenge.binding_epoch,
      },
      originalMessage: message,
    });
    if (!consumed) return ExplorerWalletFailure.RestartVerification;
    if (active.get(challenge.wallet_binding_id) === challenge.binding_epoch) {
      return { status: 200, body: { status: ExplorerWalletStatus.Ready } } as const;
    }
    return { status: 202, body: { status: ExplorerWalletStatus.Pending } } as const;
  });
}

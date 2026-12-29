import { timingSafeEqual } from 'node:crypto';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import type { OidcClientConfiguration } from '../domain/oidc-authorization.js';
import type { OidcIdentityProofAdapter, VerifiedOidcIdentity } from '../domain/trust-adapter.js';
import {
  explorerFlowDigest,
  explorerFlowToken,
  ProviderStage,
  type explorerFlowStateCustody,
} from './flow-custody.js';
import {
  explorerFlowAction,
  explorerFlowResume,
  explorerOpaqueToken,
  ExplorerFlowProtocol,
  ExplorerCallbackError,
} from './login-contract.js';
import {
  endClaimedExplorerProviderReturn,
  readExplorerProviderState,
  replaceExplorerProviderState,
} from './provider-flow-store.js';
import type { ExplorerRegistration } from './registration.js';

const providerCallbackContext = explorerFlowResume.extend({ provider_state: explorerOpaqueToken });
const providerReturn = z.union([
  providerCallbackContext.extend({ provider_code: z.string().min(1).max(2048) }),
  providerCallbackContext.extend({ provider_error: z.enum(ExplorerCallbackError) }),
]);
const matchesProvider = (registration: ExplorerRegistration, provider: OidcClientConfiguration) =>
  registration.oidc_issuer === provider.issuer && registration.oidc_client_id === provider.clientId;

const browserDigests = (input: z.infer<typeof explorerFlowResume>) => ({
  flowDigest: explorerFlowDigest(input.flow_id),
  custodyDigest: explorerFlowDigest(input.custody),
});

export async function beginExplorerProviderSignIn(
  client: PoolClient,
  registration: ExplorerRegistration,
  provider: OidcClientConfiguration,
  stateCustody: ReturnType<typeof explorerFlowStateCustody>,
  request: unknown,
) {
  const input = explorerFlowAction.safeParse(request);
  if (!input.success || !matchesProvider(registration, provider)) return undefined;
  const browser = browserDigests(input.data);
  const row = await readExplorerProviderState(client, registration, browser);
  const csrf = explorerFlowDigest(input.data.csrf_token);
  if (!row || row.csrf_digest.length !== csrf.length || !timingSafeEqual(row.csrf_digest, csrf)) {
    return undefined;
  }
  const stored = await stateCustody.read(
    input.data.flow_id,
    registration.registration_id,
    row.state_sealed,
  );
  if (!stored || ('stage' in stored && stored.stage === ProviderStage.Claimed)) return undefined;
  if ('stage' in stored) {
    return {
      state: stored.state,
      nonce: stored.nonce,
      challenge: explorerFlowDigest(stored.verifier).toString('base64url'),
      challengeMethod: ExplorerFlowProtocol.challengeMethod,
    };
  }
  const state = explorerFlowToken();
  const nonce = explorerFlowToken();
  const verifier = explorerFlowToken();
  const sealed = await stateCustody.write(input.data.flow_id, registration.registration_id, {
    callbackState: stored.callbackState,
    stage: ProviderStage.Pending,
    state,
    nonce,
    verifier,
  });
  if (
    !(await replaceExplorerProviderState(
      client,
      registration,
      browser,
      row.state_sealed,
      sealed,
      csrf,
    ))
  ) {
    return undefined;
  }
  return {
    state,
    nonce,
    challenge: explorerFlowDigest(verifier).toString('base64url'),
    challengeMethod: ExplorerFlowProtocol.challengeMethod,
  };
}

/** Claim the provider return while holding only a short database connection.
 * Redeeming the external code is a separate operation outside the transaction.
 */
export async function claimExplorerProviderReturn(
  client: PoolClient,
  registration: ExplorerRegistration,
  provider: OidcClientConfiguration,
  stateCustody: ReturnType<typeof explorerFlowStateCustody>,
  request: unknown,
) {
  const input = providerReturn.safeParse(request);
  if (!input.success || !matchesProvider(registration, provider)) return undefined;
  const browser = browserDigests(input.data);
  const row = await readExplorerProviderState(client, registration, browser);
  if (!row) return undefined;
  const stored = await stateCustody.read(
    input.data.flow_id,
    registration.registration_id,
    row.state_sealed,
  );
  if (
    !stored ||
    !('stage' in stored) ||
    stored.stage !== ProviderStage.Pending ||
    !timingSafeEqual(
      explorerFlowDigest(stored.state),
      explorerFlowDigest(input.data.provider_state),
    )
  ) {
    return undefined;
  }
  const claimed = await stateCustody.write(input.data.flow_id, registration.registration_id, {
    callbackState: stored.callbackState,
    stage: ProviderStage.Claimed,
  });
  if (
    !(await replaceExplorerProviderState(
      client,
      registration,
      browser,
      row.state_sealed,
      claimed,
      null,
    ))
  ) {
    return undefined;
  }
  const context = { browser, claimed, callbackState: stored.callbackState };
  if ('provider_error' in input.data) {
    return { ...context, failure: input.data.provider_error } as const;
  }
  return {
    ...context,
    exchange: {
      authorizationCode: input.data.provider_code,
      codeVerifier: stored.verifier,
      issuer: provider.issuer,
      clientId: provider.clientId,
      redirectUri: provider.redirectUri,
      expectedNonceDigest: `sha256:${explorerFlowDigest(stored.nonce).toString('hex')}`,
    },
  } as const;
}

type ClaimedProviderReturn = NonNullable<Awaited<ReturnType<typeof claimExplorerProviderReturn>>>;
export type ClaimedProviderCode = Extract<ClaimedProviderReturn, { exchange: unknown }>;

export async function explorerProviderFailure(
  client: PoolClient,
  registration: ExplorerRegistration,
  claim: ClaimedProviderReturn,
  error: (typeof ExplorerCallbackError)[keyof typeof ExplorerCallbackError],
) {
  if (
    !(await endClaimedExplorerProviderReturn(client, registration, claim.browser, claim.claimed))
  ) {
    return undefined;
  }
  const query = new URLSearchParams({ error, state: claim.callbackState });
  return `${registration.redirect_uri}?${query}`;
}

export async function verifyExplorerProviderReturn(
  adapter: OidcIdentityProofAdapter,
  claimed: ClaimedProviderCode,
): Promise<VerifiedOidcIdentity | undefined> {
  return verifyExplorerProviderCode(adapter, claimed.exchange);
}

export async function verifyExplorerProviderCode(
  adapter: OidcIdentityProofAdapter,
  exchange: ClaimedProviderCode['exchange'],
): Promise<VerifiedOidcIdentity | undefined> {
  const proof = await adapter.exchangeIdentityProof(exchange);
  if (
    !proof?.proofEvidence ||
    proof.issuer !== exchange.issuer ||
    proof.audience !== exchange.clientId ||
    proof.authorizedParty !== exchange.clientId ||
    `sha256:${explorerFlowDigest(proof.nonce).toString('hex')}` !== exchange.expectedNonceDigest ||
    !(proof.expiresAt.getTime() > Date.now())
  )
    return undefined;
  return proof;
}

import type { Pool, PoolClient } from 'pg';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { localOperationId } from '../domain/local-operation-id.js';
import {
  consumeExplorerCode,
  endExplorerAuthorization,
  endExplorerCode,
  renewExplorerAuthorization,
} from './authorization-store.js';
import { explorerFlowDigest, explorerFlowToken } from './flow-custody.js';
import { type ExplorerRegistration, matchesExplorerClient } from './registration.js';
import {
  explorerSessionExchange,
  explorerSessionLogout,
  explorerSessionRefresh,
  ExplorerSessionError,
} from './session-contract.js';
import {
  readExplorerExchangeContext,
  readExplorerRefreshContext,
  type ExplorerSessionContext,
} from './session-read-store.js';
import type { ExplorerTargetReadback, ObserveExplorerTarget } from './target-observation.js';
import { type createExplorerViewerProofSigner, ExplorerViewerProof } from './viewer-proof.js';

export const ExplorerSessionEligibility = {
  Current: 'current',
  Ended: 'ended',
  WalletRequired: 'wallet_required',
  Unavailable: 'unavailable',
} as const;

type CurrentViewer =
  | {
      status: typeof ExplorerSessionEligibility.Current;
      displayName: string;
      binding: Buffer;
      validUntil: Date;
    }
  | { status: typeof ExplorerSessionEligibility.Ended }
  | { status: typeof ExplorerSessionEligibility.WalletRequired }
  | { status: typeof ExplorerSessionEligibility.Unavailable };

export interface ExplorerSessionOwners {
  pool: Pool;
  registration: ExplorerRegistration;
  sign: ReturnType<typeof createExplorerViewerProofSigner>;
  observe: ObserveExplorerTarget;
  /** Recheck current Identity and module/wallet source state with the existing
   * scoped owners. All I/O here is local to the owning database transaction.
   * An independently verified serving readback must already be available.
   */
  readCurrentViewer: (
    client: PoolClient,
    registration: ExplorerRegistration,
    context: ExplorerSessionContext,
    observation: ExplorerTargetReadback | undefined,
  ) => Promise<CurrentViewer>;
}

const usesRegisteredClient = (
  registration: ExplorerRegistration,
  request: { client_id: string; scope_id: string },
) => request.client_id === registration.client_id && request.scope_id === registration.scope_id;

function matchesInstalledScope(
  registration: ExplorerRegistration,
  context: ExplorerSessionContext,
) {
  return registration.participants.some(
    (scope) =>
      scope.participant_id === context.participant_id &&
      scope.privacy_domain_id === context.privacy_domain_id &&
      scope.target_id === context.target_id,
  );
}

const lowestExpiry = (...times: Date[]) =>
  new Date(Math.min(...times.map((time) => time.getTime())));
const shifted = (time: Date, seconds: number) => new Date(time.getTime() + seconds * 1000);

async function validatedViewer(
  owners: ExplorerSessionOwners,
  client: PoolClient,
  operationId: string,
  context: ExplorerSessionContext,
  observation: ExplorerTargetReadback | undefined,
  ended: typeof ExplorerSessionError.InvalidGrant | typeof ExplorerSessionError.SignInRequired,
): Promise<
  | { error: (typeof ExplorerSessionError)[keyof typeof ExplorerSessionError] }
  | { current: Extract<CurrentViewer, { status: typeof ExplorerSessionEligibility.Current }> }
> {
  await client.query(`select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true)`, [
    context.participant_id,
    context.privacy_domain_id,
    operationId,
    onboardingActions.createSession,
  ]);
  const current = await owners.readCurrentViewer(client, owners.registration, context, observation);
  switch (current.status) {
    case ExplorerSessionEligibility.WalletRequired:
      return { error: ExplorerSessionError.WalletRequired } as const;
    case ExplorerSessionEligibility.Unavailable:
      return { error: ExplorerSessionError.Unavailable } as const;
    case ExplorerSessionEligibility.Ended:
      return { error: ended } as const;
    case ExplorerSessionEligibility.Current:
      if (
        !current.binding.equals(context.explorer_binding) ||
        !(current.validUntil.getTime() > context.current_time.getTime())
      )
        return { error: ended } as const;
      return { current } as const;
  }
}

async function replyWithProof(
  owners: ExplorerSessionOwners,
  context: ExplorerSessionContext,
  current: Extract<CurrentViewer, { status: typeof ExplorerSessionEligibility.Current }>,
  input: { sid: string; refreshHandle: string; sessionExpiry: Date; proofExpiry: Date },
) {
  const proof = await owners.sign(
    owners.registration,
    {
      identitySubjectId: context.identity_subject_id,
      principalId: context.principal_id,
      participantId: context.participant_id,
      privacyDomainId: context.privacy_domain_id,
      targetId: context.target_id,
      installationBinding: current.binding,
      authorizationId: input.sid,
      authorizationDeadline: input.proofExpiry,
    },
    context.current_time,
  );
  return {
    status: 200,
    body: {
      ...proof,
      refresh_handle: input.refreshHandle,
      session_expires_at: Math.floor(input.sessionExpiry.getTime() / 1000),
      scope_id: owners.registration.scope_id,
      participant: { id: context.participant_id, display_name: current.displayName },
    },
  } as const;
}

export async function exchangeExplorerSession(owners: ExplorerSessionOwners, request: unknown) {
  const parsed = explorerSessionExchange.safeParse(request);
  if (!parsed.success) return ExplorerSessionError.InvalidRequest;
  const { registration } = owners;
  if (!matchesExplorerClient(registration, parsed.data)) return ExplorerSessionError.ClientDenied;
  const codeDigest = explorerFlowDigest(parsed.data.code);
  const pkceChallenge = explorerFlowDigest(parsed.data.code_verifier).toString('base64url');
  const staged = await readExplorerExchangeContext(
    owners.pool,
    registration,
    codeDigest,
    pkceChallenge,
  );
  const observation = staged ? await owners.observe(registration, staged) : undefined;
  return runScopedTransaction(
    owners.pool,
    { actionIntentId: onboardingActions.createSession },
    localOperationId,
    async (client, operationId) => {
      const ctx = await readExplorerExchangeContext(
        client,
        registration,
        codeDigest,
        pkceChallenge,
      );
      if (!ctx) return ExplorerSessionError.InvalidGrant;
      if (!matchesInstalledScope(registration, ctx)) {
        await endExplorerCode(client, registration, codeDigest);
        return ExplorerSessionError.InvalidGrant;
      }
      const viewer = await validatedViewer(
        owners,
        client,
        operationId,
        ctx,
        observation,
        ExplorerSessionError.InvalidGrant,
      );
      if ('error' in viewer) {
        if (viewer.error !== ExplorerSessionError.Unavailable)
          await endExplorerCode(client, registration, codeDigest);
        return viewer.error;
      }
      const { current } = viewer;

      const sid = localOperationId();
      const refreshHandle = explorerFlowToken();
      const sessionExpiry = lowestExpiry(
        ctx.verified_until,
        shifted(ctx.current_time, ExplorerViewerProof.maximumSessionSeconds),
      );
      const idleExpiry = lowestExpiry(
        sessionExpiry,
        shifted(ctx.current_time, ExplorerViewerProof.maximumIdleSeconds),
      );
      const proofExpiry = lowestExpiry(idleExpiry, current.validUntil);
      const consumed = await consumeExplorerCode(client, registration, {
        codeDigest,
        pkceChallenge,
        explorerBinding: current.binding,
        sid,
        refreshDigest: explorerFlowDigest(refreshHandle),
        idleExpiresAt: idleExpiry,
        absoluteExpiresAt: sessionExpiry,
      });
      if (!consumed) return ExplorerSessionError.InvalidGrant;
      return replyWithProof(owners, ctx, current, {
        sid,
        refreshHandle,
        sessionExpiry,
        proofExpiry,
      });
    },
  );
}

export async function refreshExplorerSession(owners: ExplorerSessionOwners, request: unknown) {
  const parsed = explorerSessionRefresh.safeParse(request);
  if (!parsed.success) return ExplorerSessionError.InvalidRequest;
  const { registration } = owners;
  if (!usesRegisteredClient(registration, parsed.data)) return ExplorerSessionError.ClientDenied;
  const refreshDigest = explorerFlowDigest(parsed.data.refresh_handle);
  const staged = await readExplorerRefreshContext(owners.pool, registration, refreshDigest);
  const observation = staged ? await owners.observe(registration, staged) : undefined;
  return runScopedTransaction(
    owners.pool,
    { actionIntentId: onboardingActions.createSession },
    localOperationId,
    async (client, operationId) => {
      const ctx = await readExplorerRefreshContext(client, registration, refreshDigest);
      if (!ctx || !matchesInstalledScope(registration, ctx)) {
        await endExplorerAuthorization(client, registration, refreshDigest);
        return ExplorerSessionError.SignInRequired;
      }
      const viewer = await validatedViewer(
        owners,
        client,
        operationId,
        ctx,
        observation,
        ExplorerSessionError.SignInRequired,
      );
      if ('error' in viewer) {
        if (viewer.error !== ExplorerSessionError.Unavailable)
          await endExplorerAuthorization(client, registration, refreshDigest);
        return viewer.error;
      }
      const { current } = viewer;
      const sessionExpiry = lowestExpiry(ctx.verified_until, ctx.absolute_expires_at);
      const idleExpiry = lowestExpiry(
        sessionExpiry,
        shifted(ctx.current_time, ExplorerViewerProof.maximumIdleSeconds),
      );
      const proofExpiry = lowestExpiry(idleExpiry, current.validUntil);
      if (
        !(await renewExplorerAuthorization(client, registration, {
          refreshDigest,
          explorerBinding: current.binding,
          idleExpiresAt: idleExpiry,
        }))
      )
        return ExplorerSessionError.SignInRequired;
      return replyWithProof(owners, ctx, current, {
        sid: ctx.sid,
        refreshHandle: parsed.data.refresh_handle,
        sessionExpiry,
        proofExpiry,
      });
    },
  );
}

export async function logoutExplorerSession(
  pool: Pool,
  registration: ExplorerRegistration,
  request: unknown,
) {
  const parsed = explorerSessionLogout.safeParse(request);
  if (!parsed.success) return ExplorerSessionError.InvalidRequest;
  if (!usesRegisteredClient(registration, parsed.data)) return ExplorerSessionError.ClientDenied;
  await runScopedTransaction(
    pool,
    { actionIntentId: onboardingActions.createSession },
    localOperationId,
    (client) =>
      endExplorerAuthorization(
        client,
        registration,
        explorerFlowDigest(parsed.data.refresh_handle),
      ),
  );
  return { status: 204 } as const;
}

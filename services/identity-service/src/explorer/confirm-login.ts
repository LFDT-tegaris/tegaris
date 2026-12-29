import type { Pool, PoolClient } from 'pg';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { localOperationId } from '../domain/local-operation-id.js';
import {
  explorerFlowDigest,
  explorerFlowToken,
  type explorerFlowStateCustody,
} from './flow-custody.js';
import { issueExplorerCode, readExplorerConfirmationContext } from './flow-store.js';
import { explorerFlowAction } from './login-contract.js';
import type { ExplorerRegistration } from './registration.js';
import type { ExplorerTargetReadback, ObserveExplorerTarget } from './target-observation.js';

export const ExplorerConfirmation = {
  ProviderRequired: 'provider-required',
  WalletRequired: 'wallet-required',
  Unavailable: 'unavailable',
  Authorized: 'authorized',
  Invalid: 'invalid',
} as const;

type SelectedContext = NonNullable<Awaited<ReturnType<typeof readExplorerConfirmationContext>>>;

export async function confirmExplorerLogin(
  pool: Pool,
  registration: ExplorerRegistration,
  stateCustody: ReturnType<typeof explorerFlowStateCustody>,
  body: unknown,
  currentAccess: (
    client: PoolClient,
    selected: SelectedContext,
    observation: ExplorerTargetReadback | undefined,
  ) => Promise<
    | typeof ExplorerConfirmation.WalletRequired
    | typeof ExplorerConfirmation.Unavailable
    | typeof ExplorerConfirmation.Authorized
    | typeof ExplorerConfirmation.Invalid
  >,
  observe: ObserveExplorerTarget,
) {
  const input = explorerFlowAction.safeParse(body);
  if (!input.success) return { status: ExplorerConfirmation.Invalid } as const;
  const browser = {
    flowDigest: explorerFlowDigest(input.data.flow_id),
    custodyDigest: explorerFlowDigest(input.data.custody),
    csrfDigest: explorerFlowDigest(input.data.csrf_token),
  };
  const staged = await readExplorerConfirmationContext(
    pool,
    registration,
    browser,
    browser.csrfDigest,
  );
  const observation = staged ? await observe(registration, staged) : undefined;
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
      if (!selected) return { status: ExplorerConfirmation.ProviderRequired } as const;
      if (
        !registration.participants.some(
          (scope) =>
            scope.participant_id === selected.participant_id &&
            scope.privacy_domain_id === selected.privacy_domain_id &&
            scope.target_id === selected.target_id,
        )
      ) {
        return { status: ExplorerConfirmation.Invalid } as const;
      }
      await client.query(`select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true)`, [
        selected.participant_id,
        selected.privacy_domain_id,
        operationId,
        onboardingActions.createSession,
      ]);
      const outcome = await currentAccess(client, selected, observation);
      if (outcome !== ExplorerConfirmation.Authorized) return { status: outcome };
      const state = await stateCustody.open(
        input.data.flow_id,
        registration.registration_id,
        selected.state_sealed,
      );
      if (!state) return { status: ExplorerConfirmation.Unavailable } as const;
      const code = explorerFlowToken();
      const issued = await issueExplorerCode(client, registration, {
        ...browser,
        codeDigest: explorerFlowDigest(code),
        explorerBinding: selected.explorer_binding,
      });
      if (!issued) return { status: ExplorerConfirmation.Invalid } as const;
      return {
        status: ExplorerConfirmation.Authorized,
        location: `${registration.redirect_uri}?${new URLSearchParams({ code, state })}`,
      } as const;
    },
  );
}

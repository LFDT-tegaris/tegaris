import type { FastifyInstance } from 'fastify';
import {
  walletRpcChallengeRequest,
  walletRpcIssueRequest,
} from '../../../packages/security-kernel/src/wallet-rpc.js';
import { onboardingErrors } from '../../../packages/security-kernel/src/onboarding-identifiers.js';
import type { WalletRpcService } from './domain/wallet-rpc-service.js';

function logOutcome(
  operation: string,
  requestId: unknown,
  outcome: string,
  error?: unknown,
  leaseId?: string,
) {
  const code =
    error && typeof error === 'object' && 'code' in error ? String(error.code) : undefined;
  process.stderr.write(
    JSON.stringify({
      boundary: 'wallet_rpc_authentication',
      operation,
      outcome,
      requestId:
        typeof requestId === 'string' && /^[0-9a-f-]{36}$/u.test(requestId) ? requestId : undefined,
      leaseId,
      category: error instanceof Error ? error.name : undefined,
      guardCode:
        error instanceof Error && /^PC-AUTH-0002-WALLET-[A-Z-]{1,80}$/u.test(error.message)
          ? error.message
          : undefined,
      databaseCode: code && /^[0-9A-Z]{5}$/u.test(code) ? code : undefined,
    }) + '\n',
  );
}

/** Wallet possession, scoped source and one-use proof replace browser-session
 * authentication only for this dedicated credential issuer. */
export function registerWalletRpcRoutes(app: FastifyInstance, service: WalletRpcService) {
  app.post('/v1/identity/wallet-rpc/challenges', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    const input = walletRpcChallengeRequest.safeParse(request.body);
    if (!input.success)
      return reply.code(400).send({ code: onboardingErrors.invalidAuthentication });
    try {
      return reply.code(201).send(await service.challenge(input.data));
    } catch (error) {
      logOutcome('challenge', request.headers['x-request-id'], 'UNAVAILABLE', error);
      return reply.code(403).send({ code: onboardingErrors.invalidAuthentication });
    }
  });
  app.post('/v1/identity/wallet-rpc/leases', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    const input = walletRpcIssueRequest.safeParse(request.body);
    if (!input.success)
      return reply.code(400).send({ code: onboardingErrors.invalidAuthentication });
    try {
      const result = await service.issue(input.data);
      logOutcome('issue', request.headers['x-request-id'], 'ISSUED', undefined, result.leaseId);
      return reply.code(201).send(result);
    } catch (error) {
      logOutcome('issue', request.headers['x-request-id'], 'REJECTED', error);
      return reply.code(403).send({ code: onboardingErrors.invalidAuthentication });
    }
  });
}

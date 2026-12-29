import type { PoolClient } from 'pg';
import type {
  NotificationAsyncEnvelope,
  NotificationAsyncInputClaims,
  NotificationAsyncCapacityClaims,
} from '../../../../packages/security-kernel/src/operations-configuration/notification-async.js';

export interface NotificationAsyncSelector {
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly environmentId: string;
  readonly generationId: string;
  readonly requestId: string;
  readonly workerInstallationDigest: string;
}
export interface NotificationAsyncOriginal {
  readonly input: NotificationAsyncEnvelope;
  readonly capacity: NotificationAsyncEnvelope;
  readonly inputPayloadDigest: string;
  readonly capacityPayloadDigest: string;
  readonly consumer: {
    readonly stage: 'STAGED' | 'EFFECTIVE';
    readonly processInstanceId: string;
    readonly configurationDigest: string;
    readonly buildDigest: string;
    readonly mountedArtifactsDigest: string;
    readonly observationDigest: string;
  };
}
export interface CurrentNotificationAsync {
  readonly input: Readonly<NotificationAsyncInputClaims>;
  readonly capacity: Readonly<NotificationAsyncCapacityClaims>;
  readonly original: NotificationAsyncOriginal;
  readonly committedGenerationDigest: string;
}
export class NotificationAsyncOwnerUnavailable extends Error {
  readonly code = 'OPS_NOTIFICATION_ASYNC_OWNER_UNBOUND';
  constructor() {
    super('OPS_NOTIFICATION_ASYNC_OWNER_UNBOUND');
  }
}

/** Derive custody only from immutable, admitted execution and consumer records
 * on this scoped client. Never rely on caller documents, readiness flags,
 * direct binding writes or injected verifiers. */
export async function readNotificationAsyncOriginal(
  _client: PoolClient,
  _selector: NotificationAsyncSelector,
): Promise<NotificationAsyncOriginal> {
  throw new NotificationAsyncOwnerUnavailable();
}
/** Fail closed without a native owner. Beyond signatures, check role, request,
 * READ COMMITTED scope, installed qualification, reviewer eligibility and
 * freshness of trust roots, revocations and sources.
 * Before and after consumption, check custody of the paused, mounted consumer,
 * this environment's committed generation, store/provider/rate limits and original
 * expiry. Keep one client and transaction. Preserve originals if uncertain.
 * STAGED or EFFECTIVE alone never authorizes external dispatch. */
export async function withCurrentNotificationAsync<T>(
  _client: PoolClient,
  _selector: NotificationAsyncSelector,
  _consume: (client: PoolClient, admitted: CurrentNotificationAsync) => Promise<T>,
): Promise<T> {
  throw new NotificationAsyncOwnerUnavailable();
}

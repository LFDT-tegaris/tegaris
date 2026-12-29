import type { PoolClient } from 'pg';
import type { IdentityEnvelopeRecoveryEnrollment } from '../contracts/identity-envelope-recovery.js';
import type { IdentityRuntimeVerifier } from '../domain/identity-runtime-crypto.js';
import {
  captureEnrolledIdentityEnvelopeIssuerReplacementSource,
  captureIdentityEnvelopeRotationSource,
} from './identity-envelope-rotation-candidate.js';

/** V1 still requires genuine normal credential continuation. Only the distinct
 * V2 owner re-authenticates enrolled independent replacement custody. */
export function captureIdentityEnvelopeRecoveryIssuerSource(
  client: PoolClient,
  enrollment: IdentityEnvelopeRecoveryEnrollment,
  verifier?: IdentityRuntimeVerifier,
) {
  return enrollment.schemaVersion === 2
    ? captureEnrolledIdentityEnvelopeIssuerReplacementSource(
        client,
        enrollment,
        enrollment.enrollmentId,
        verifier,
      )
    : captureIdentityEnvelopeRotationSource(client, enrollment, enrollment.request, verifier);
}

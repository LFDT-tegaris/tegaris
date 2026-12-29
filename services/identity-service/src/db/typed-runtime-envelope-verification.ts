import type { PoolClient } from 'pg';
import { createHash } from 'node:crypto';
import {
  assertIdentityEnvelopeSigningTrust,
  decodeIdentityAuthorityEnvelope,
  decodeEnvelopeProposal,
  verifyIdentityAuthorityEnvelopeCose,
} from '@openpc/security-kernel';
import {
  decodeCbor,
  MAX_CBOR_BYTES,
} from '../../../../packages/security-kernel/src/canonical-cbor.js';
import { AuthorityFenceError } from './authority-fence.js';
import { fenceIdentityEnvelopeSigningTrust } from './identity-envelope-signing-store.js';

export interface TypedRuntimeEnvelopeBytes {
  representation: string;
  semantic_cbor: Buffer;
  semantic_digest: Buffer;
  cose_sign1: Buffer;
}
/** Authenticate the exact target-scoped signed parent under its existing
 * signing/profile/key fence. Current envelope/Platform checks are separate. */
export async function verifyTypedRuntimeEnvelope(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string },
  row: TypedRuntimeEnvelopeBytes,
) {
  if (
    row.representation !== 'TYPED_V1' ||
    row.cose_sign1[0] !== 0xd2 ||
    !createHash('sha256').update(row.semantic_cbor).digest().equals(row.semantic_digest)
  )
    throw new AuthorityFenceError();
  const cose = decodeCbor(row.cose_sign1.subarray(1), MAX_CBOR_BYTES + 1024);
  if (!Array.isArray(cose) || cose.length !== 4 || !Buffer.isBuffer(cose[2]))
    throw new AuthorityFenceError();
  const artifact = decodeIdentityAuthorityEnvelope(cose[2]);
  const proposal = decodeEnvelopeProposal(artifact.proposalBytes);
  if (
    !artifact.proposalBytes.equals(row.semantic_cbor) ||
    proposal.participantId !== scope.participantId ||
    artifact.signer.participantId !== scope.participantId ||
    artifact.signer.privacyDomainId !== scope.privacyDomainId
  )
    throw new AuthorityFenceError();
  const current = await fenceIdentityEnvelopeSigningTrust(
    client,
    {
      ...scope,
      environmentId: artifact.signer.environmentId,
    },
    artifact.proposalBytes,
  );
  assertIdentityEnvelopeSigningTrust(cose[2], current.trust, current.recordedAtNs);
  if (!verifyIdentityAuthorityEnvelopeCose(current.trust.publicKeySpkiDer, cose[2], row.cose_sign1))
    throw new AuthorityFenceError();
  return proposal;
}

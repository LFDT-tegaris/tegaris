import type { KeyObject } from 'node:crypto';
import { SignJWT } from 'jose';
import { z } from 'zod';
import { chainIdSchema } from '../domain/chain-id.js';
import { localOperationId } from '../domain/local-operation-id.js';
import { explorerOpaqueToken } from './login-contract.js';
import { ExplorerReadProtocol, type ExplorerRegistration } from './registration.js';

export const ExplorerViewerProof = {
  algorithm: 'EdDSA',
  type: 'openpc-explorer-viewer+jwt',
  maximumSeconds: 45,
  maximumFutureSkewSeconds: 2,
  tokenType: 'Bearer',
  maximumIdleSeconds: 15 * 60,
  maximumSessionSeconds: 8 * 60 * 60,
} as const;

const id = z.uuid().refine((value) => value === value.toLowerCase());
const unixSeconds = z.number().int().positive();
const viewerProofClaims = z.strictObject({
  iss: z.string().min(1),
  aud: z.string().min(1),
  azp: z.string().min(1),
  sub: id,
  principal_id: id,
  participant_id: id,
  privacy_domain_id: id,
  scope_id: z.string().min(1),
  chain_id: chainIdSchema,
  operation: z.literal(ExplorerReadProtocol.operation),
  explorer_binding: explorerOpaqueToken,
  sid: id,
  jti: id,
  iat: unixSeconds,
  exp: unixSeconds,
  cnf: z.strictObject({ 'x5t#S256': explorerOpaqueToken }),
});

type ProofViewer = {
  readonly identitySubjectId: string;
  readonly principalId: string;
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly targetId: string;
  readonly installationBinding: Buffer;
  readonly authorizationId: string;
  readonly authorizationDeadline: Date;
};

export function createExplorerViewerProofSigner(key: KeyObject, keyId: string) {
  if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') {
    throw new Error('Explorer signing key is not a private Ed25519 key');
  }
  return async (registration: ExplorerRegistration, viewer: ProofViewer, now: Date) => {
    if (
      keyId !== registration.signing_key_id ||
      !registration.participants.some(
        (scope) =>
          scope.participant_id === viewer.participantId &&
          scope.privacy_domain_id === viewer.privacyDomainId &&
          scope.target_id === viewer.targetId,
      )
    )
      throw new Error('Explorer signing scope unavailable');
    const issuedAt = Math.floor(now.getTime() / 1000);
    const expiresAt = Math.min(
      issuedAt + ExplorerViewerProof.maximumSeconds,
      Math.floor(viewer.authorizationDeadline.getTime() / 1000),
    );
    if (!(expiresAt > issuedAt)) throw new Error('Explorer authorization has expired');
    const claims = viewerProofClaims.parse({
      iss: registration.issuer,
      aud: registration.audience,
      azp: registration.client_id,
      sub: viewer.identitySubjectId,
      principal_id: viewer.principalId,
      participant_id: viewer.participantId,
      privacy_domain_id: viewer.privacyDomainId,
      scope_id: registration.scope_id,
      chain_id: registration.chain_id,
      operation: registration.operation,
      explorer_binding: viewer.installationBinding.toString('base64url'),
      sid: viewer.authorizationId,
      jti: localOperationId(),
      iat: issuedAt,
      exp: expiresAt,
      cnf: { 'x5t#S256': registration.core_leaf_sha256 },
    });
    const token = await new SignJWT(claims)
      .setProtectedHeader({
        alg: ExplorerViewerProof.algorithm,
        typ: ExplorerViewerProof.type,
        kid: keyId,
      })
      .sign(key);
    return {
      token_type: ExplorerViewerProof.tokenType,
      viewer_proof: token,
      expires_at: expiresAt,
    };
  };
}

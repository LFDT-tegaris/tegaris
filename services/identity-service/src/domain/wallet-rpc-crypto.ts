import { createHash, createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import {
  walletRpcLeaseClaimsSchema,
  walletRpcProtocol,
  type WalletRpcLeaseClaims,
} from '../../../../packages/security-kernel/src/wallet-rpc.js';
import type { HumanPolicyPredictionInput } from './human-policy-prediction.js';

function keyId(key: Buffer) {
  return 'sha256:' + createHash('sha256').update(key).digest('hex');
}
function publicKey(bytes: Buffer): KeyObject {
  const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1')
    throw new Error('Wallet RPC issuer key rejected');
  return key;
}
export function createWalletRpcLeaseSigner(privateBytes: Buffer, publicBytes: Buffer) {
  const key = createPrivateKey({ key: privateBytes, format: 'der', type: 'pkcs8' });
  publicKey(publicBytes);
  if (!createPublicKey(key).export({ format: 'der', type: 'spki' }).equals(publicBytes))
    throw new Error('Wallet RPC issuer key mismatch');
  const kid = keyId(publicBytes);
  return (claims: WalletRpcLeaseClaims) =>
    new SignJWT(walletRpcLeaseClaimsSchema.parse(claims))
      .setProtectedHeader({ alg: 'ES256', kid, typ: walletRpcProtocol.tokenType })
      .sign(key);
}
export function createWalletRpcLeaseVerifier(trustedKeys: readonly Buffer[]) {
  if (trustedKeys.length === 0) throw new Error('Wallet RPC trust unavailable');
  const keys = trustedKeys.map((bytes) => ({ id: keyId(bytes), key: publicKey(bytes) }));
  if (new Set(keys.map((key) => key.id)).size !== keys.length)
    throw new Error('Duplicate wallet RPC issuer');
  return async (token: string, audience: string, now: Date): Promise<WalletRpcLeaseClaims> => {
    if (token.length > 8192) throw new Error('Wallet RPC lease rejected');
    for (const key of keys) {
      try {
        const { payload, protectedHeader } = await jwtVerify(token, key.key, {
          algorithms: ['ES256'],
          issuer: walletRpcProtocol.issuer,
          audience,
          typ: walletRpcProtocol.tokenType,
          currentDate: now,
          clockTolerance: 0,
          requiredClaims: ['iss', 'aud', 'sub', 'jti', 'iat', 'exp'],
        });
        if (
          Object.keys(protectedHeader).sort().join(',') !== 'alg,kid,typ' ||
          protectedHeader.kid !== key.id
        )
          continue;
        const claims = walletRpcLeaseClaimsSchema.parse(payload);
        if (claims.iat * 1000 > now.getTime()) continue;
        return claims;
      } catch {
        /* Only the pinned issuer and this closed purpose-specific claim set verify. */
      }
    }
    throw new Error('Wallet RPC lease rejected');
  };
}
const NativeWalletCommand = {
  VerifyHumanWallet: 'VERIFY_HUMAN_WALLET_AUTHENTICATION',
  VerifyExplorerWallet: 'VERIFY_EXPLORER_WALLET_SIGNATURE',
} as const;

function evaluateWalletProof(
  command: (typeof NativeWalletCommand)[keyof typeof NativeWalletCommand],
  input: unknown,
): unknown {
  const binary =
    process.env.OPENPC_POLICY_CORE_BIN ??
    fileURLToPath(new URL('../../../../target/debug/openpc-policy-evaluator', import.meta.url));
  return JSON.parse(
    execFileSync(binary, [], {
      input: JSON.stringify({ command, value: input }),
      encoding: 'utf8',
      timeout: 10_000,
      maxBuffer: 16_384,
      windowsHide: true,
    }),
  );
}

export function verifyExplorerWalletSignature(input: {
  message: string;
  signature: string;
  walletAddress: string;
}): boolean {
  return z
    .strictObject({ verified: z.boolean() })
    .parse(evaluateWalletProof(NativeWalletCommand.VerifyExplorerWallet, input)).verified;
}
/** Existing native crypto/authority evaluator; never accept a public prediction. */
export function verifyHumanWalletAuthentication(input: {
  prediction: HumanPolicyPredictionInput;
  walletBindingId: string;
  message: string;
  signature: string;
}) {
  const result = evaluateWalletProof(NativeWalletCommand.VerifyHumanWallet, input);
  return z
    .strictObject({
      identity: z.literal('OPENPC-WALLET-AUTHENTICATION-1'),
      authority: z.literal('NONE'),
      principalId: z.uuidv7(),
      identitySubjectId: z.uuidv7(),
      sourceDigest: z.string().regex(/^[0-9a-f]{64}$/u),
      validUntilNs: z.string().regex(/^[1-9][0-9]{0,19}$/u),
    })
    .parse(result);
}

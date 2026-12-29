import { createHash, randomBytes } from 'node:crypto';
import { CompactEncrypt, compactDecrypt } from 'jose';
import { z } from 'zod';
import { ExplorerFlowProtocol, explorerOpaqueToken } from './login-contract.js';

const stateType = 'openpc-explorer-flow-state+jwe';
const stateAlgorithm = 'dir';
const stateEncryption = 'A256GCM';
const stateEncryptionKeyBytes = 32;

export const explorerFlowToken = () =>
  randomBytes(ExplorerFlowProtocol.opaqueTokenBytes).toString('base64url');
export const explorerFlowDigest = (token: string) =>
  createHash('sha256').update(token, 'ascii').digest();

const ProviderStage = {
  Pending: 'provider-pending',
  Claimed: 'provider-claimed',
} as const;
const emptyState = z.strictObject({ callbackState: explorerOpaqueToken });
const waitingState = emptyState.extend({
  stage: z.literal(ProviderStage.Pending),
  state: explorerOpaqueToken,
  nonce: explorerOpaqueToken,
  verifier: explorerOpaqueToken,
});
const claimedState = emptyState.extend({ stage: z.literal(ProviderStage.Claimed) });
const browserState = z.union([emptyState, waitingState, claimedState]);
export { ProviderStage };
export type ExplorerBrowserState = z.infer<typeof browserState>;

/** The approved Identity configuration supplies a dedicated key. The database
 * retains encrypted callback state and never receives the value of that key.
 */
export function explorerFlowStateCustody(key: Uint8Array) {
  if (key.byteLength !== stateEncryptionKeyBytes)
    throw new Error('Invalid Explorer state custody key');
  const encryptionKey = Uint8Array.from(key);
  async function write(
    flowId: string,
    registrationId: string,
    state: ExplorerBrowserState,
  ): Promise<Buffer> {
    const payload = Buffer.from(JSON.stringify([flowId, registrationId, state]), 'utf8');
    const sealed = await new CompactEncrypt(payload)
      .setProtectedHeader({
        typ: stateType,
        alg: stateAlgorithm,
        enc: stateEncryption,
      })
      .encrypt(encryptionKey);
    return Buffer.from(sealed, 'ascii');
  }
  async function read(
    flowId: string,
    registrationId: string,
    sealed: Buffer,
  ): Promise<ExplorerBrowserState | undefined> {
    try {
      const { plaintext, protectedHeader } = await compactDecrypt(
        sealed.toString('ascii'),
        encryptionKey,
        {
          keyManagementAlgorithms: [stateAlgorithm],
          contentEncryptionAlgorithms: [stateEncryption],
        },
      );
      const payload: unknown = JSON.parse(Buffer.from(plaintext).toString('utf8'));
      if (
        protectedHeader.typ === stateType &&
        Array.isArray(payload) &&
        payload.length === 3 &&
        payload[0] === flowId &&
        payload[1] === registrationId
      ) {
        return browserState.parse(payload[2]);
      }
    } catch {
      return undefined;
    }
    return undefined;
  }
  return {
    seal: (flowId: string, registrationId: string, callbackState: string) =>
      write(flowId, registrationId, { callbackState }),
    open: async (flowId: string, registrationId: string, sealed: Buffer) =>
      (await read(flowId, registrationId, sealed))?.callbackState,
    write,
    read,
  };
}

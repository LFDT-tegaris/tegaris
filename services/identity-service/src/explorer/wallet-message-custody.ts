import { CompactEncrypt, compactDecrypt } from 'jose';

const messageType = 'openpc-explorer-wallet-challenge+jwe';
const keyManagement = 'dir';
const encryption = 'A256GCM';
const custodyKeyBytes = 32;

/** Use a dedicated key resolved by the approved Identity configuration owner.
 * A wallet message cannot be opened as login state or for another challenge.
 */
export function explorerWalletMessageCustody(key: Uint8Array) {
  if (key.byteLength !== custodyKeyBytes) throw new Error('Invalid Explorer wallet custody key');
  const material = Uint8Array.from(key);
  return {
    async sealMessage(challengeId: string, message: string): Promise<Buffer> {
      const text = Buffer.from(JSON.stringify([challengeId, message]), 'utf8');
      const sealed = await new CompactEncrypt(text)
        .setProtectedHeader({ typ: messageType, alg: keyManagement, enc: encryption })
        .encrypt(material);
      return Buffer.from(sealed, 'ascii');
    },
    async openMessage(challengeId: string, sealed: Buffer): Promise<string | undefined> {
      try {
        const { plaintext, protectedHeader } = await compactDecrypt(
          sealed.toString('ascii'),
          material,
          {
            keyManagementAlgorithms: [keyManagement],
            contentEncryptionAlgorithms: [encryption],
          },
        );
        const value: unknown = JSON.parse(Buffer.from(plaintext).toString('utf8'));
        if (
          protectedHeader.typ === messageType &&
          Array.isArray(value) &&
          value.length === 2 &&
          value[0] === challengeId &&
          typeof value[1] === 'string'
        ) {
          return value[1];
        }
      } catch {
        return undefined;
      }
      return undefined;
    },
  };
}

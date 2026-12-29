import { createPublicKey } from 'node:crypto';

/** Require the canonical P-256 public key used by the local installation artifacts. */
export function isCanonicalP256Spki(value: Buffer): boolean {
  try {
    const key = createPublicKey({ key: value, format: 'der', type: 'spki' });
    return (
      key.asymmetricKeyType === 'ec' &&
      key.asymmetricKeyDetails?.namedCurve === 'prime256v1' &&
      key.export({ type: 'spki', format: 'der' }).equals(value)
    );
  } catch {
    return false;
  }
}

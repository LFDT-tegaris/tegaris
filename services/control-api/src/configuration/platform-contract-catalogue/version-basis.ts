import { sha256 } from '../digest.js';
import { ConfigurationRepositoryError } from '../persistence/types.js';
/** Reusing a source version can change the target logical contract and ABI,
 * but never silently changes its configured network, address, code or policy. */
export function assertConfiguredVersionIdentity(source: Record<string, unknown>, proposed: object) {
  const fields = [
    'chainId',
    'networkId',
    'genesisDigest',
    'contractAddress',
    'codeDigest',
    'proxyAddress',
    'implementationAddress',
    'implementationCodeDigest',
    'transactionPolicy',
  ] as const;
  const current = proposed as Record<string, unknown>;
  const identity = (value: Record<string, unknown>) =>
    Object.fromEntries(fields.map((key) => [key, value[key] ?? null]));
  if (sha256(identity(source)) !== sha256(identity(current)))
    throw new ConfigurationRepositoryError('PC-FACT-4001');
}

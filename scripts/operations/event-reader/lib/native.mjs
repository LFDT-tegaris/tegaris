import { resolve } from 'node:path';
import { toolingSettings, projectRoot } from './config.mjs';
import { capture } from './process.mjs';
// Source-built evaluator, never the historical PTV codec. No chain/network I/O.
export async function upgradeDigest(value) {
  const result = JSON.parse(
    await capture(resolve(projectRoot, toolingSettings.nativeCodec), [], {
      input: JSON.stringify({ command: 'WALLET_RPC_UPGRADE_DIGEST', value }),
    }),
  );
  if (
    result.identity !== 'PC-WALLET-WS-UPGRADE-1/PC-CBOR-1' ||
    !/^[a-f0-9]{64}$/u.test(result.digest || '')
  )
    throw Error('Canonical upgrade digest rejected');
  return result.digest;
}

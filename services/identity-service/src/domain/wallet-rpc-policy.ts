import { humanWalletAuthenticationProfile } from '../../../../packages/security-kernel/src/runtime-identity-profiles.js';
import { configuredDurationMs } from '../../../../packages/security-kernel/src/test-ttl-policy.js';
import { walletRpcProtocol } from '../../../../packages/security-kernel/src/wallet-rpc.js';

/** The same signed policy is carried in the authority source and its versioned
 * authentication domain. Runtime need not guess an issuer's environment values. */
export function humanWalletRpcRuntimePolicy(signerId: string) {
  return {
    ...humanWalletAuthenticationProfile,
    signerId,
    leaseIssuer: walletRpcProtocol.issuer,
    leaseTokenType: walletRpcProtocol.tokenType,
    requestPurpose: walletRpcProtocol.requestPurpose,
    requestProofMaximumMs: configuredDurationMs(
      'walletRpcRequestProofMs',
      walletRpcProtocol.normalRequestProofMs,
    ),
  };
}

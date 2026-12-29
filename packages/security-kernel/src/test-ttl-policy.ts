import { createHash } from 'node:crypto';

/** Explicit local test exception; never infer enablement from a caller or QA fixture. */
export const testTtlProfile = 'LOCAL_TEST' as const;

const settings = {
  sessionIdleMs: ['OPENPC_TEST_SESSION_IDLE_MS', 86_400_000],
  sessionAbsoluteMs: ['OPENPC_TEST_SESSION_ABSOLUTE_MS', 518_400_000],
  stepUpFreshnessMs: ['OPENPC_TEST_STEP_UP_FRESHNESS_MS', 86_400_000],
  approvalMs: ['OPENPC_TEST_APPROVAL_TTL_MS', 518_400_000],
  candidateMs: ['OPENPC_TEST_CANDIDATE_TTL_MS', 518_400_000],
  reviewMs: ['OPENPC_TEST_REVIEW_TTL_MS', 518_400_000],
  oidcTransactionMs: ['OPENPC_TEST_OIDC_TRANSACTION_TTL_MS', 1_800_000],
  webauthnChallengeMs: ['OPENPC_TEST_WEBAUTHN_CHALLENGE_TTL_MS', 1_800_000],
  walletRpcLeaseMs: ['OPENPC_TEST_WALLET_RPC_LEASE_TTL_MS', 7_200_000],
  walletRpcChallengeMs: ['OPENPC_TEST_WALLET_RPC_CHALLENGE_TTL_MS', 1_800_000],
  walletRpcRequestProofMs: ['OPENPC_TEST_WALLET_RPC_REQUEST_PROOF_TTL_MS', 60_000],
} as const;

export type TestTtlPurpose = keyof typeof settings;
export type TestTtlDurations = Readonly<Record<TestTtlPurpose, number>>;
export interface TestTtlPolicy {
  readonly profile: typeof testTtlProfile;
  readonly durations: TestTtlDurations;
  readonly sources: Readonly<Record<TestTtlPurpose, 'environment' | 'test-default'>>;
  readonly digest: `sha256:${string}`;
}

// All consumers, including browser timeout fields, can represent this without
// timer overflow. Reject malformed values rather than silently using defaults.
const maximumDurationMs = 2_147_483_647;

export function resolveTestTtlPolicy(
  environment: Readonly<Record<string, string | undefined>>,
): TestTtlPolicy | undefined {
  const optIn = environment.OPENPC_TEST_TTL_OVERRIDES;
  // Compose passes optional interpolation as empty strings when unset.
  const configured = Object.values(settings).some(([key]) => Boolean(environment[key]));
  if (optIn !== undefined && optIn !== '0' && optIn !== '1')
    throw new Error('OPENPC_TEST_TTL_OVERRIDES must be 0 or 1');
  if (optIn !== '1') {
    if (configured) throw new Error('Test TTL values require OPENPC_TEST_TTL_OVERRIDES=1');
    return undefined;
  }
  if (environment.OPENPC_LOCAL_RUNTIME !== '1')
    throw new Error('Test TTL overrides require explicit local runtime');
  if (
    environment.OPENPC_LOCAL_QA_DURATION_PROFILE !== undefined ||
    environment.IDENTITY_LOCAL_QA_SESSION_TIMEOUT_MS !== undefined
  )
    throw new Error('Test TTL overrides cannot be combined with legacy QA duration settings');

  const durations = {} as Record<TestTtlPurpose, number>;
  const sources = {} as Record<TestTtlPurpose, 'environment' | 'test-default'>;
  for (const purpose of Object.keys(settings) as TestTtlPurpose[]) {
    const [key, fallback] = settings[purpose];
    const raw = environment[key] === '' ? undefined : environment[key];
    if (raw !== undefined && !/^[1-9][0-9]*$/u.test(raw))
      throw new Error(`${key} must be positive integer milliseconds`);
    const value = raw === undefined ? fallback : Number(raw);
    if (!Number.isSafeInteger(value) || value > maximumDurationMs)
      throw new Error(`${key} exceeds the supported millisecond range`);
    durations[purpose] = value;
    sources[purpose] = raw === undefined ? 'test-default' : 'environment';
  }
  if (durations.sessionIdleMs >= durations.sessionAbsoluteMs)
    throw new Error('Test session idle lifetime must be less than its absolute lifetime');
  if (durations.stepUpFreshnessMs > durations.sessionAbsoluteMs)
    throw new Error('Test step-up freshness cannot exceed the session absolute lifetime');
  if (durations.walletRpcRequestProofMs > durations.walletRpcLeaseMs)
    throw new Error('Wallet request proof lifetime cannot exceed the RPC lease lifetime');
  if (durations.walletRpcLeaseMs < 1000 || durations.walletRpcLeaseMs % 1000 !== 0)
    throw new Error('Wallet RPC lease lifetime must be a positive whole number of seconds');

  const digest = `sha256:${createHash('sha256')
    .update(JSON.stringify({ profile: testTtlProfile, durations }))
    .digest('hex')}` as const;
  return Object.freeze({
    profile: testTtlProfile,
    durations: Object.freeze(durations),
    sources: Object.freeze(sources),
    digest,
  });
}

let runtimePolicy: TestTtlPolicy | undefined;
let initialized = false;

/** Startup-bound process policy. Changing an env file requires an owner restart. */
export function runtimeTestTtlPolicy(): TestTtlPolicy | undefined {
  if (!initialized) {
    runtimePolicy = resolveTestTtlPolicy(process.env);
    initialized = true;
  }
  return runtimePolicy;
}

export function configuredDurationMs(purpose: TestTtlPurpose, normalMs: number): number {
  return runtimeTestTtlPolicy()?.durations[purpose] ?? normalMs;
}

/** Trusted startup options, with no user input or secrets, for existing DB guards. */
export function testTtlPostgresOptions(policy: TestTtlPolicy | undefined): string {
  if (!policy) return '';
  return [
    `-c openpc.test_ttl_profile=${policy.profile}`,
    `-c openpc.test_ttl_digest=${policy.digest}`,
    ...(Object.keys(settings) as TestTtlPurpose[]).map(
      (purpose) =>
        `-c ${settings[purpose][0].replace('OPENPC_', 'openpc.').toLowerCase()}=${policy.durations[purpose]}`,
    ),
  ].join(' ');
}

/** Independent publication lifetime; does not rotate the session TTL profile. */
export function runtimeSnapshotLifetimeMs(environment: {
  readonly OPENPC_TEST_IDENTITY_SNAPSHOT_TTL_MS?: string;
  readonly OPENPC_TEST_TTL_OVERRIDES?: string;
  readonly OPENPC_LOCAL_RUNTIME?: string;
}): number {
  const raw = environment.OPENPC_TEST_IDENTITY_SNAPSHOT_TTL_MS;
  const enabled = environment.OPENPC_TEST_TTL_OVERRIDES === '1';
  if (raw && (!enabled || environment.OPENPC_LOCAL_RUNTIME !== '1'))
    throw new Error('Identity snapshot test lifetime requires explicit local test profile');
  if (!enabled) return 60_000;
  if (environment.OPENPC_LOCAL_RUNTIME !== '1')
    throw new Error('Identity snapshot test lifetime requires local runtime');
  const value = raw ? Number(raw) : 21_600_000;
  if (
    (raw && !/^[1-9][0-9]*$/u.test(raw)) ||
    !Number.isSafeInteger(value) ||
    value < 60_000 ||
    value > 21_600_000
  )
    throw new Error('Identity snapshot lifetime must be between one minute and six hours');
  return value;
}

/** Separate from session-policy fingerprints and snapshot validity. */
export function workloadAssertionLifetimeMs(environment: {
  readonly OPENPC_TEST_WORKLOAD_ASSERTION_TTL_MS?: string;
  readonly OPENPC_TEST_IDENTITY_SNAPSHOT_TTL_MS?: string;
  readonly OPENPC_TEST_TTL_OVERRIDES?: string;
  readonly OPENPC_LOCAL_RUNTIME?: string;
}): number {
  const raw = environment.OPENPC_TEST_WORKLOAD_ASSERTION_TTL_MS;
  if (
    raw &&
    (environment.OPENPC_TEST_TTL_OVERRIDES !== '1' || environment.OPENPC_LOCAL_RUNTIME !== '1')
  )
    throw new Error('Workload assertion test lifetime requires explicit local test profile');
  if (environment.OPENPC_TEST_TTL_OVERRIDES !== '1') return 60_000;
  const snapshot = runtimeSnapshotLifetimeMs(environment);
  const value = raw ? Number(raw) : 3_600_000;
  if (
    (raw && !/^[1-9][0-9]*$/u.test(raw)) ||
    !Number.isSafeInteger(value) ||
    value < 1000 ||
    value > snapshot
  )
    throw new Error('Workload assertion lifetime must be within snapshot lifetime');
  return value;
}

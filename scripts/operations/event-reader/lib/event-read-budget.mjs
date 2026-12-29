// Client patience follows recorded configuration; it never supplies runtime
// authority. A successor records its exact HTTP profile without rewriting the
// original provider preparation or frozen runner configuration.
const RESPONSE_RESERVE_MS = 1_000;
const MAXIMUM_ENVELOPE_MS = 60_000;
const CLIENT_HEADROOM_MS = 5_000;

export function eventReadClientTimeout(run, body) {
  let method;
  try { method = JSON.parse(body)?.method; } catch { return undefined; }
  if (method !== 'eth_getLogs') return undefined;
  const successor = run.state.resources.currentEventReadConfiguration ?? run.state.resources.eventReadConfiguration;
  const original = run.state.resources.eventProviders?.profiles?.filter(entry => entry.kind === 'read');
  const profile = successor?.httpProfile ?? (original?.length === 1 ? original[0].profile : undefined);
  const envelope = profile?.timeout_budget_millis;
  if (!Number.isSafeInteger(envelope) || envelope <= RESPONSE_RESERVE_MS || envelope > MAXIMUM_ENVELOPE_MS)
    throw Error('Recorded qualified event HTTP profile budget unavailable');
  return envelope + CLIENT_HEADROOM_MS;
}

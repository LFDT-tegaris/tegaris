/** Parse a provider response without treating optional metadata as authority. */
export function parseOidcCallbackParameters(
  parameters: URLSearchParams,
  expectedIssuer: string,
  maximumCodeLength: number,
): { code: string; state: string } | undefined {
  const allowed = new Set(['code', 'state', 'iss', 'session_state']);
  for (const name of parameters.keys()) {
    if (!allowed.has(name) || parameters.getAll(name).length !== 1) return undefined;
  }
  const code = parameters.get('code');
  const state = parameters.get('state');
  const issuer = parameters.get('iss');
  const providerSession = parameters.get('session_state');
  if (
    !code ||
    code.length > maximumCodeLength ||
    !state ||
    state.length < 32 ||
    state.length > 256 ||
    (issuer !== null && issuer !== expectedIssuer) ||
    (providerSession !== null && (providerSession.length === 0 || providerSession.length > 512))
  )
    return undefined;
  return { code, state };
}

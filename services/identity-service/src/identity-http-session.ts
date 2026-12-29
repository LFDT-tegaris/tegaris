/** Existing cookie and same-origin contract shared by Identity HTTP owners. */
export function sessionTokenFromCookie(cookie: string | undefined): string | undefined {
  return cookie
    ?.split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith('__Host-openpc_session='))
    ?.slice('__Host-openpc_session='.length);
}
export function sameOrigin(
  headers: Record<string, string | string[] | undefined>,
): { readonly origin: string; readonly host: string } | undefined {
  const { origin, host } = headers;
  if (typeof origin !== 'string' || typeof host !== 'string') return undefined;
  try {
    return new URL(origin).host === host ? { origin, host } : undefined;
  } catch {
    return undefined;
  }
}

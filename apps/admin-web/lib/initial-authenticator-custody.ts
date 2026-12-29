export const initialAuthenticatorKey = 'openpc:initial-authenticator-original:v1';

export function initialAuthenticatorPresent() {
  try {
    return (
      localStorage.getItem(initialAuthenticatorKey) !== null ||
      Object.keys(sessionStorage).some((key) => key.startsWith('openpc:authenticator-enrollment:'))
    );
  } catch {
    return true;
  }
}

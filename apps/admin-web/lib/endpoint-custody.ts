export const endpointCustodyKey = 'openpc:notification-endpoint-original:v2';
export function endpointOriginalPresent() {
  try {
    return localStorage.getItem(endpointCustodyKey) !== null;
  } catch {
    return true;
  }
}

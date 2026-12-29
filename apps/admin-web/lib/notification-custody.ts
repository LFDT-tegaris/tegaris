export const notificationCustodyKey = 'openpc:notification-original:v2';
export function notificationOriginalPresent() {
  try {
    return localStorage.getItem(notificationCustodyKey) !== null;
  } catch {
    return true;
  }
}

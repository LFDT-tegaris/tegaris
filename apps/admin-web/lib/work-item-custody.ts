export const workItemCustodyKey = 'openpc:work-item-original:v2';
export function workItemOriginalPresent() {
  try {
    return localStorage.getItem(workItemCustodyKey) !== null;
  } catch {
    return true;
  }
}

export const occurrenceStageKey = 'openpc:occurrence-stage-original:v1';
export function occurrenceStagePresent() {
  try {
    return localStorage.getItem(occurrenceStageKey) !== null;
  } catch {
    return true;
  }
}

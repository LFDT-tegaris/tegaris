'use client';
export const evidenceExportOriginalKey = 'openpc:evidence-export-create:v2';
export function evidenceExportOriginalPresent() {
  try {
    return localStorage.getItem(evidenceExportOriginalKey) !== null;
  } catch {
    return true;
  }
}

/** Browser/BFF public problems. Disclosure/status semantics live in contracts. */
export const uiProblemCodes = Object.freeze({
  hiddenOrNotFound: 'PC-AUTH-0005',
  unavailable: 'PC-INTEGRATION-5001',
  invalidRequest: 'PC-DATA-6004',
  staleContext: 'PC-DATA-6007',
} as const);

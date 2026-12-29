import {
  platformMakerLegacyKey,
  platformMakerOriginalKey,
  platformMakerReviewKey,
} from './platform-envelope-maker';

/** Do not invalidate a session-bound Platform review or unresolved owner request. */
export function platformEnvelopeWorkPresent() {
  try {
    return [
      platformMakerLegacyKey,
      platformMakerOriginalKey,
      platformMakerReviewKey,
      'openpc:platform-envelope-decision-original:v1',
      'openpc:platform-envelope-submission-review:v1',
      'openpc:platform-envelope-submission-original:v1',
      'openpc:platform-authority-proof-original:v1',
    ].some((key) => localStorage.getItem(key) !== null);
  } catch {
    return true;
  }
}

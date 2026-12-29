'use client';
import { evidenceExportOriginalPresent } from '../lib/evidence-export-custody';
import { type SimulationActor } from '../lib/event-simulation';
import { readEvidenceReview, type EvidenceReviewSnapshot } from '../lib/evidence-review';
import { evidenceOriginalPresent } from '../lib/evidence-custody';
import { interactionOriginalPresent } from '../lib/interaction-custody';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
  readerAdmissionKey,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
import { GovernedDecisionView } from './governed-decision';
function otherOriginalPresent() {
  try {
    return (
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      providerQualificationDraftPresent() ||
      interactionOriginalPresent() ||
      evidenceExportOriginalPresent() ||
      evidenceOriginalPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent()
    );
  } catch {
    return true;
  }
}
export function EvidenceDecision({
  actor,
  value,
  refresh,
  onBusyChange,
}: {
  actor: SimulationActor;
  value: EvidenceReviewSnapshot;
  refresh: () => Promise<unknown>;
  onBusyChange: (busy: boolean) => void;
}) {
  return (
    <GovernedDecisionView
      actor={actor}
      value={value}
      refresh={refresh}
      decisionKey={readerAdmissionDecisionKey}
      readSnapshot={readEvidenceReview}
      otherOriginalPresent={otherOriginalPresent}
      onBusyChange={onBusyChange}
      successText="The original approval was recorded. The maker must execute the reviewed operation; approval does not prove deletion, export or runtime effect."
      conflictText="Another saved governed decision needs attention in its original workspace."
      busyText="Another governed request is open in a different tab."
    />
  );
}

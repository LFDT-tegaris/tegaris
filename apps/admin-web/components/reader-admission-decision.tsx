'use client';
import { type SimulationActor } from '../lib/event-simulation';
import {
  readReaderAdmissionSnapshot,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
  readerAdmissionKey,
  legacyReaderAdmissionPresent,
  type ReaderAdmissionSnapshot,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { GovernedDecisionView } from './governed-decision';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
function otherOriginalPresent() {
  try {
    return (
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      providerQualificationDraftPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent()
    );
  } catch {
    return true;
  }
}
export function ReaderAdmissionDecisionView({
  actor,
  value,
  refresh,
}: {
  actor: SimulationActor;
  value: ReaderAdmissionSnapshot;
  refresh: () => Promise<unknown>;
}) {
  return (
    <GovernedDecisionView
      actor={actor}
      value={value}
      refresh={refresh}
      decisionKey={readerAdmissionDecisionKey}
      readSnapshot={readReaderAdmissionSnapshot}
      otherOriginalPresent={otherOriginalPresent}
      successText="The original approval decision was recorded. Reader qualification remains separate."
      conflictText="Another saved reader admission needs attention in its original workspace."
      busyText="Reader admission work is open in another new-UI tab."
    />
  );
}

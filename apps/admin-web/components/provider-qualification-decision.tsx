'use client';
import { type SimulationActor } from '../lib/event-simulation';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
  readerAdmissionKey,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import {
  readProviderDecisionSnapshot,
  providerQualificationDraftPresent,
  type ProviderDecisionSnapshot,
} from '../lib/provider-qualification';
import { GovernedDecisionView } from './governed-decision';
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
export function ProviderQualificationDecisionView({
  actor,
  value,
  refresh,
}: {
  actor: SimulationActor;
  value: ProviderDecisionSnapshot;
  refresh: () => Promise<unknown>;
}) {
  return (
    <GovernedDecisionView
      actor={actor}
      value={value}
      refresh={refresh}
      decisionKey={readerAdmissionDecisionKey}
      readSnapshot={(actor, id, signal) =>
        readProviderDecisionSnapshot(actor, id, value.kind, signal)
      }
      otherOriginalPresent={otherOriginalPresent}
      successText="The original approval decision was recorded. The provider operation and routing remain separate."
      conflictText="Another saved approval decision needs attention in its original workspace."
      busyText="Another governed request is open in a new-UI tab."
    />
  );
}

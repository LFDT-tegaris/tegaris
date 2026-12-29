'use client';
import { contractOriginalPresent, legacyContractPresent } from '../lib/contract-custody';
import { deploymentOriginalPresent, legacyDeploymentPresent } from '../lib/deployment-custody';
import { type SimulationActor } from '../lib/event-simulation';
import {
  archiveLegacyModuleTransaction,
  hasLegacyModuleApproval,
  legacyModuleTransactionPresent,
  moduleLifecycleDraftKey,
} from '../lib/module-lifecycle-custody';
import { useEffect, useState } from 'react';
import { Button, Text } from '@chakra-ui/react';
import { useReaderAdmissionLease } from '../lib/use-workflow-lease';
import {
  readModuleLifecycleSnapshot,
  type ModuleLifecycleSnapshot,
} from '../lib/module-lifecycle-review';
import {
  readModuleRegistrationSnapshot,
  type ModuleRegistrationSnapshot,
} from '../lib/module-registration';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
  readerAdmissionKey,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { GovernedDecisionView } from './governed-decision';
import {
  moduleUpgradeVerificationKey,
  readModuleUpgradeSnapshot,
  type ModuleUpgradeSnapshot,
} from '../lib/module-upgrade';
function otherOriginalPresent() {
  try {
    if (
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      localStorage.getItem(moduleLifecycleDraftKey) !== null ||
      localStorage.getItem('openpc:module-upgrade-draft:v1') !== null ||
      providerQualificationDraftPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent() ||
      contractOriginalPresent() ||
      legacyContractPresent() ||
      deploymentOriginalPresent() ||
      legacyDeploymentPresent() ||
      legacyModuleTransactionPresent()
    )
      return true;
    return false;
  } catch {
    return true;
  }
}
export function ModuleLifecycleDecision({
  actor,
  value,
  refresh,
}: {
  actor: SimulationActor;
  value: ModuleLifecycleSnapshot | ModuleRegistrationSnapshot | ModuleUpgradeSnapshot;
  refresh: () => Promise<unknown>;
}) {
  const id = value.approval.approvalRequestId.slice(-36);
  const [legacy, setLegacy] = useState<boolean>();
  useEffect(() => setLegacy(hasLegacyModuleApproval(actor, id)), [actor, id]);
  if (legacy === undefined) return <Text aria-busy="true">Checking saved review…</Text>;
  if (legacy && value.kind === 'module-upgrade')
    return (
      <Text role="status">
        A saved older upgrade review needs attention in its original custody. It remains unchanged.
      </Text>
    );
  if (legacy && (value.kind === 'module-install' || value.kind === 'module-enable'))
    return <RetainLegacyReview actor={actor} value={value} onRetained={() => setLegacy(false)} />;
  return (
    <GovernedDecisionView
      actor={actor}
      value={value}
      refresh={refresh}
      decisionKey={readerAdmissionDecisionKey}
      verificationKey={value.kind === 'module-upgrade' ? moduleUpgradeVerificationKey : undefined}
      readSnapshot={(actor, id, signal) =>
        value.kind === 'module-registration'
          ? readModuleRegistrationSnapshot(actor, id, signal)
          : value.kind === 'module-upgrade'
            ? readModuleUpgradeSnapshot(actor, id, signal)
            : readModuleLifecycleSnapshot(actor, id, value.kind, signal)
      }
      otherOriginalPresent={otherOriginalPresent}
      successText="The original approval decision was recorded. Module installation and activation remain separate."
      conflictText="Another saved approval decision needs attention in its original workspace."
      busyText="Another governed request is open in a new-UI tab."
    />
  );
}

function RetainLegacyReview({
  actor,
  value,
  onRetained,
}: {
  actor: SimulationActor;
  value: ModuleLifecycleSnapshot;
  onRetained: () => void;
}) {
  const lease = useReaderAdmissionLease();
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const id = value.approval.approvalRequestId.slice(-36);
  async function retain() {
    if (busy || !lease.isHeld()) return;
    setBusy(true);
    try {
      const current = await readModuleLifecycleSnapshot(
        actor,
        id,
        value.kind,
        AbortSignal.timeout(15_000),
      );
      if (
        !lease.isHeld() ||
        current.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        current.approval.state !== 'APPROVED' ||
        current.candidate.state !== 'CONSUMED' ||
        !current.candidate.operationRef ||
        current.candidate.candidateDigest !== value.candidate.candidateDigest ||
        !hasLegacyModuleApproval(actor, id)
      )
        throw Error('Original is not consumed');
      archiveLegacyModuleTransaction(actor, id);
      setMessage('The exact Workbench record was retained in history.');
      onRetained();
    } catch {
      setMessage('The original review could not be retained. It remains unchanged.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
      <h2 className="text-base font-semibold">Saved Workbench review</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        The original decision remains saved. Once its candidate has been consumed, retain the exact
        record in history before starting another review.
      </Text>
      {message && (
        <Text role="status" className="mt-3 text-sm">
          {message}
        </Text>
      )}
      <Button
        variant="outline"
        className="mt-4 cursor-pointer"
        disabled={
          busy ||
          lease.state !== 'held' ||
          value.approval.state !== 'APPROVED' ||
          value.candidate.state !== 'CONSUMED'
        }
        onClick={() => void retain()}
      >
        Retain completed Workbench review
      </Button>
    </section>
  );
}

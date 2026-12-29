'use client';
import { Button, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { notifySessionChange } from '../lib/session-sync';
import { sessionChangeLeaseName } from '../lib/use-workflow-lease';
import { workItemOriginalPresent } from '../lib/work-item-custody';
import { hasPlatformBootstrapOriginal } from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import { notificationOriginalPresent } from '../lib/notification-custody';
import { endpointOriginalPresent } from '../lib/endpoint-custody';
import { deploymentOriginalPresent, legacyDeploymentPresent } from '../lib/deployment-custody';
import { contractOriginalPresent, legacyContractPresent } from '../lib/contract-custody';
import { contractDraftPresent } from '../lib/contract-draft';
import { legacyReaderAdmissionPresent, readerAdmissionPresent } from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { credentialReplacementPresent } from '../lib/credential-replacement-custody';
import { initialAuthenticatorPresent } from '../lib/initial-authenticator-custody';
import { administrationReservationPresent } from '../lib/administration-reservation-custody';
import { occurrenceStagePresent } from '../lib/occurrence-stage-custody';
import { renewalWorkPresent } from '../lib/workload-renewal-workflow';
import { directoryDecisionPresent } from '../lib/directory-decision-custody';
import { directoryMakerPresent } from '../lib/directory-maker-custody';
import { recoveryDecisionPresent } from '../lib/recovery-decision-custody';
import { recoveryMakerPresent } from '../lib/recovery-maker-custody';
import { interactionOriginalPresent } from '../lib/interaction-custody';
import { evidenceOriginalPresent } from '../lib/evidence-custody';
import { evidenceExportOriginalPresent } from '../lib/evidence-export-custody';
import { policySetCreationPresent } from '../lib/policy-set-custody';
import { policyAuthorPendingPresent } from '../lib/policy-workbench-custody';

type Context = { participantId: string; privacyDomainId: string };
export function ContextSelection({
  sessionId,
  contexts,
  current,
  revalidate,
  compact = false,
  autoSelectSingle = false,
  participantName,
}: {
  sessionId: string;
  contexts: Context[];
  current?: Context;
  revalidate: () => Promise<unknown>;
  compact?: boolean;
  autoSelectSingle?: boolean;
  participantName?: string;
}) {
  const [selected, setSelected] = useState('');
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const attempted = useRef(false);
  const key = (c: Context) => `${c.participantId}:${c.privacyDomainId}`;
  const selection = contexts.find((c) => key(c) === selected);
  const marker = `openpc:automatic-context-attempt:${sessionId}`;
  async function enter(target: Context | undefined, automatic = false) {
    if (!target || busy || (current && key(current) === key(target))) return 'blocked';
    if (!automatic) {
      try {
        if (localStorage.getItem(marker)) {
          setStatus(
            'The previous selection may still be running. Refresh and check your current workspace.',
          );
          return 'blocked';
        }
      } catch {
        setStatus('Workspace selection is unavailable. Check browser storage and try again.');
        return 'blocked';
      }
    }
    if (
      localStorage.getItem('openpc:session-change-attempt:v1') !== null ||
      workItemOriginalPresent() ||
      hasPlatformBootstrapOriginal() ||
      platformEnvelopeWorkPresent() ||
      notificationOriginalPresent() ||
      endpointOriginalPresent() ||
      deploymentOriginalPresent() ||
      legacyDeploymentPresent() ||
      contractOriginalPresent() ||
      legacyContractPresent() ||
      contractDraftPresent() ||
      policySetCreationPresent() ||
      policyAuthorPendingPresent() ||
      readerAdmissionPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent() ||
      credentialReplacementPresent() ||
      initialAuthenticatorPresent() ||
      administrationReservationPresent() ||
      occurrenceStagePresent() ||
      renewalWorkPresent() ||
      directoryDecisionPresent() ||
      directoryMakerPresent() ||
      recoveryDecisionPresent() ||
      recoveryMakerPresent() ||
      interactionOriginalPresent() ||
      evidenceOriginalPresent() ||
      evidenceExportOriginalPresent()
    ) {
      setStatus('Check the saved original request before changing context.');
      return 'blocked';
    }
    setBusy(true);
    setStatus('Entering the selected Participant context…');
    let dispatched = false;
    try {
      const currentSession = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
      if (!currentSession.ok) throw Error('Session read unavailable');
      const snapshot = await currentSession.json();
      if (!snapshot.authenticated || snapshot.sessionId !== sessionId) {
        await revalidate();
        setStatus('Your session changed. Check the current workspace.');
        return 'rejected';
      }
      dispatched = true;
      const response = await fetch('/api/v1/ui/session/context', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...target, expectedSessionId: sessionId }),
      });
      if (response.ok || response.status >= 500) notifySessionChange();
      if (response.ok) {
        window.location.reload();
        return 'success';
      }
      if (response.status >= 500) {
        await revalidate();
        setStatus('The outcome was not confirmed. Check the current context before trying again.');
        return 'uncertain';
      }
      setStatus('Context selection was not confirmed. Refresh your session and try again.');
      return 'rejected';
    } catch {
      notifySessionChange();
      await revalidate();
      setStatus('The outcome was not confirmed. Check the current context before trying again.');
      return dispatched ? 'uncertain' : 'blocked';
    } finally {
      setBusy(false);
    }
  }
  async function selectContext(target: Context | undefined) {
    if (!target || busy) return;
    if (!navigator.locks) {
      setStatus('Workspace selection is unavailable in this browser.');
      return;
    }
    try {
      await navigator.locks.request(sessionChangeLeaseName, { ifAvailable: true }, async (lock) => {
        if (!lock) {
          setStatus('A session change is in progress in another tab.');
          return;
        }
        try {
          if (localStorage.getItem(marker)) {
            setStatus('The previous selection may still be running. Check your current workspace.');
            return;
          }
          localStorage.setItem(marker, 'started');
        } catch {
          setStatus('Workspace selection is unavailable. Check browser storage and try again.');
          return;
        }
        const result = await enter(target, true);
        if (result === 'blocked' || result === 'rejected') localStorage.removeItem(marker);
      });
    } catch {
      setStatus(
        'Workspace selection could not be confirmed. Check your session before trying again.',
      );
    }
  }
  useEffect(() => {
    if (!autoSelectSingle || contexts.length !== 1 || attempted.current) return;
    attempted.current = true;
    void selectContext(contexts[0]);
    // Only one automatic selection is allowed for the current session.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoSelectSingle, contexts, sessionId]);
  if (!contexts.length) return null;
  return (
    <section
      className={compact ? 'w-full' : 'mb-8 max-w-[650px]'}
      aria-label="Choose Participant context"
    >
      <h2 className="mb-2 text-base font-semibold">Choose Participant context</h2>
      <Text className="mb-4 text-sm text-[var(--ui-muted)]">
        Select a workspace available to your account.
      </Text>
      {compact ? (
        <div
          className="max-h-[320px] space-y-1 overflow-y-auto"
          aria-label="Available Participant contexts"
        >
          {contexts.map((context) => {
            const active = Boolean(current && key(current) === key(context));
            return (
              <Button
                key={key(context)}
                variant="ghost"
                disabled={busy}
                aria-disabled={busy || active}
                aria-current={active ? 'true' : undefined}
                onClick={() => void selectContext(context)}
                className={`h-auto w-full cursor-pointer justify-start gap-3 whitespace-normal rounded-md px-3 py-2.5 text-left text-[var(--ui-text)] hover:bg-[var(--ui-subtle)] ${active && !busy ? '!opacity-100' : ''}`}
              >
                <span
                  aria-hidden="true"
                  className={`h-2.5 w-2.5 shrink-0 rounded-full ${active ? 'bg-[#16a34a]' : 'bg-transparent'}`}
                />
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-medium">
                    {participantName ?? 'Participant'} {active ? '· Current' : ''}
                  </span>
                  <span className="mt-1 block break-all text-xs font-normal text-[var(--ui-muted)]">
                    {context.participantId}
                  </span>
                  <span className="mt-1 block break-all text-xs font-normal text-[var(--ui-muted)]">
                    Privacy domain: {context.privacyDomainId}
                  </span>
                </span>
              </Button>
            );
          })}
        </div>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2" aria-label="Available Participant contexts">
          {contexts.map((context) => {
            const value = key(context);
            const active = current && key(current) === value;
            return (
              <button
                key={value}
                type="button"
                disabled={busy}
                aria-pressed={selected === value}
                onClick={() => setSelected(value)}
                className={`cursor-pointer rounded-lg border p-4 text-left text-sm ${selected === value ? 'border-[var(--ui-link)] bg-[var(--ui-subtle)]' : 'border-[var(--ui-border)] bg-[var(--ui-surface)]'}`}
              >
                <span className="block font-semibold">
                  {participantName ?? 'Participant'} {active ? '· Current' : ''}
                </span>
                <span className="mt-2 block break-all text-xs text-[var(--ui-muted)]">
                  {context.participantId}
                </span>
                <span className="mt-2 block break-all text-xs text-[var(--ui-muted)]">
                  Privacy domain: {context.privacyDomainId}
                </span>
              </button>
            );
          })}
        </div>
      )}
      {!compact && (
        <div className="mt-4 flex justify-end">
          <Button
            className="cursor-pointer rounded-md bg-[var(--ui-button-bg)] px-4 text-white"
            disabled={!selection || busy || Boolean(current && selected === key(current))}
            onClick={() => void selectContext(selection)}
          >
            Enter context
          </Button>
        </div>
      )}
      {status && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </section>
  );
}

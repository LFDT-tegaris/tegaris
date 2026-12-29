'use client';
import { Button, IconButton, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { UserRound } from 'lucide-react';
import { z } from 'zod';
import { PageActionItem, PageActionsMenu } from './page-actions';
import { notifySessionChange } from '../lib/session-sync';
import { useSessionChangeLease } from '../lib/use-workflow-lease';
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
const pendingKey = 'openpc:session-change-attempt:v1';
const resultSchema = z.object({
  operationId: z.uuidv7(),
  resourceRef: z.string(),
  actionIntentId: z.enum(['ACT-IDENTITY_DELETE_SESSION-V1', 'ACT-IDENTITY_CREATE_SESSION-V1']),
  state: z.literal('SUCCEEDED'),
  truthState: z.literal('SUCCESS'),
});
export function SessionActions({
  sessionId,
  revalidate,
  placement = 'page',
}: {
  placement?: 'page' | 'account';
  sessionId: string;
  revalidate: () => Promise<unknown>;
}) {
  const [busy, setBusy] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const lease = useSessionChangeLease(menuOpen || busy);
  const [uncertain, setUncertain] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [originalConflict, setOriginalConflict] = useState(false);
  const inFlight = useRef(false);
  useEffect(() => {
    setLoaded(false);
    if (lease.state !== 'held') return;
    try {
      setUncertain(localStorage.getItem(pendingKey) !== null);
    } catch {
      setUncertain(true);
    }
    setLoaded(true);
  }, [lease.state, sessionId]);
  async function change(method: 'PATCH' | 'DELETE') {
    if (inFlight.current || uncertain || !loaded || !lease.isHeld()) return;
    if (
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
      setOriginalConflict(true);
      return;
    }
    inFlight.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
      const session = z
        .object({ authenticated: z.literal(true), sessionId: z.string() })
        .parse(current.ok ? await current.json() : undefined);
      if (
        session.sessionId !== sessionId ||
        !lease.isHeld() ||
        localStorage.getItem(pendingKey) !== null ||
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
      )
        throw new Error('Session changed');
      const original = JSON.stringify({ sessionId, method });
      localStorage.setItem(pendingKey, original);
      if (localStorage.getItem(pendingKey) !== original || !lease.isHeld())
        throw new Error('Could not retain original');
      dispatched = true;
      const response = await fetch('/api/v1/ui/local-session', {
        method,
        headers: { 'X-OpenPC-Expected-Session-Id': sessionId },
      });
      notifySessionChange();
      const parsed = resultSchema.safeParse(await response.json());
      const action =
        method === 'DELETE' ? 'ACT-IDENTITY_DELETE_SESSION-V1' : 'ACT-IDENTITY_CREATE_SESSION-V1';
      if (
        !response.ok ||
        !parsed.success ||
        parsed.data.actionIntentId !== action ||
        parsed.data.resourceRef !== `urn:openpc:resource:${sessionId}` ||
        !lease.isHeld() ||
        localStorage.getItem(pendingKey) !== original
      )
        throw new Error('Outcome unknown');
      localStorage.removeItem(pendingKey);
      if (localStorage.getItem(pendingKey) !== null)
        throw new Error('Original could not be cleared');
      window.location.reload();
    } catch {
      notifySessionChange();
      try {
        setUncertain(dispatched || localStorage.getItem(pendingKey) !== null);
      } catch {
        setUncertain(true);
      }
      await revalidate();
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }
  const blocked = busy || uncertain || !loaded || lease.state !== 'held';
  return (
    <div className="text-right">
      <PageActionsMenu
        onOpenChange={setMenuOpen}
        trigger={
          placement === 'account' ? (
            <IconButton
              variant="outline"
              size="sm"
              aria-label="Account"
              title="Account"
              className="cursor-pointer rounded-[50%] border-[var(--ui-border)] bg-[var(--ui-surface)] text-[var(--ui-text)]"
            >
              <UserRound size={16} aria-hidden="true" />
            </IconButton>
          ) : undefined
        }
      >
        {placement === 'account' && (
          <PageActionItem value="advanced" disabled={blocked}>
            <a
              href="/session"
              onClick={(event) => {
                if (
                  blocked ||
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
                  event.preventDefault();
                  setOriginalConflict(true);
                }
              }}
            >
              Session and context
            </a>
          </PageActionItem>
        )}
        <PageActionItem value="refresh-session">
          <Button
            variant="ghost"
            justifyContent="flex-start"
            width="full"
            disabled={blocked}
            onClick={() => void change('PATCH')}
          >
            Refresh session
          </Button>
        </PageActionItem>
        <PageActionItem value="end-session">
          <Button
            variant="ghost"
            justifyContent="flex-start"
            width="full"
            disabled={blocked}
            onClick={() => void change('DELETE')}
          >
            Sign out
          </Button>
        </PageActionItem>
      </PageActionsMenu>
      {originalConflict && (
        <Text role="alert" className="mt-2 max-w-[320px] text-sm text-[var(--ui-error)]">
          Check the saved original request before changing the session.
        </Text>
      )}
      {uncertain && (
        <Text role="alert" className="mt-2 max-w-[320px] text-sm text-[var(--ui-error)]">
          A session change could not be confirmed. The original is saved; reconcile it before
          another change.
        </Text>
      )}
      {menuOpen && lease.state === 'busy' && (
        <Text role="alert" className="mt-2 max-w-[320px] text-sm text-[var(--ui-error)]">
          Another tab is changing the session. Try again when it finishes.
        </Text>
      )}
      {lease.state === 'unavailable' && (
        <Text role="alert" className="mt-2 max-w-[320px] text-sm text-[var(--ui-error)]">
          This browser cannot safely coordinate session changes.
        </Text>
      )}
    </div>
  );
}

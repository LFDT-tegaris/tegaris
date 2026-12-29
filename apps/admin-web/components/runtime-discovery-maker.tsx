'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { readerSetupReviewFresh } from '../lib/reader-setup';
import {
  readRuntimeDiscoveryDraft,
  readRuntimeDiscoveryOriginal,
  runtimeDiscoveryDraftKey,
} from '../lib/runtime-discovery';
import { useRuntimeDiscovery } from '../lib/use-runtime-discovery';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';

export function RuntimeDiscoveryMaker() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Request']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before recording a target.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const maker = useRuntimeDiscovery(actor),
    [targetId, setTargetId] = useState(''),
    [reason, setReason] = useState(''),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading'),
    [invalid, setInvalid] = useState(false);
  useEffect(() => {
    try {
      const draft = readRuntimeDiscoveryDraft();
      if (draft && !sameSimulationActor(draft.actor, actor)) {
        setDraftStatus('blocked');
        return;
      }
      if (draft) {
        setTargetId(draft.targetId);
        setReason(draft.reason);
      }
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }, [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  function change(id: string, nextReason: string) {
    setTargetId(id);
    setReason(nextReason);
    setInvalid(false);
    try {
      const current = readRuntimeDiscoveryDraft();
      if (current && !sameSimulationActor(current.actor, actor)) throw Error('Other draft');
      if (!id && !nextReason) localStorage.removeItem(runtimeDiscoveryDraftKey);
      else
        localStorage.setItem(
          runtimeDiscoveryDraftKey,
          JSON.stringify({ actor, targetId: id, reason: nextReason }),
        );
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (readRuntimeDiscoveryOriginal() === null && readRuntimeDiscoveryDraft() === null) {
        setTargetId('');
        setReason('');
      }
    } catch {
      setDraftStatus('blocked');
    }
  }
  const saved = maker.saved,
    disabled = draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/targets">Runtime targets</BackLink>
      <h1>Record runtime target</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Record a target for this Participant. Authentication, authority publication and activation
        are separate steps.
      </Text>
      {maker.message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {maker.message}
        </Text>
      )}
      {maker.lease.state === 'unavailable' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate runtime setup.
        </Text>
      )}
      {maker.lease.state === 'busy' && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Reader, data-view or runtime setup is open in another new-UI tab.
        </Text>
      )}
      {draftStatus === 'blocked' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved draft belongs to another workspace. It remains unchanged.
        </Text>
      )}
      {maker.loaded && (saved === undefined || (saved && !maker.own)) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved discovery needs attention in its original session and workspace.
        </Text>
      )}
      {maker.loaded && saved === null && (
        <form
          className="mt-7"
          onSubmit={(e) => {
            e.preventDefault();
            if (
              !reason.trim() ||
              (targetId.trim() && !z.uuidv7().safeParse(targetId.trim()).success)
            ) {
              setInvalid(true);
              return;
            }
            void maker.prepare({ actor, targetId, reason });
          }}
        >
          <h2 className="text-base font-semibold">Target details</h2>
          <FloatingInput
            label="Transport target ID (optional)"
            maxLength={36}
            value={targetId}
            disabled={disabled}
            onChange={(e) => change(e.target.value, reason)}
          />
          <Text className="text-sm text-[var(--ui-muted)]">
            Use the UUID bound to the target transport certificate, or leave blank to allocate a new
            target ID.
          </Text>
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={reason}
            disabled={disabled}
            onChange={(e) => change(targetId, e.target.value)}
          />
          {invalid && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Enter a reason and, if supplied, a valid UUIDv7 target ID.
            </Text>
          )}
          <Flex className="justify-end gap-2">
            {(targetId || reason) && (
              <Button
                type="button"
                variant="outline"
                disabled={disabled}
                onClick={() => change('', '')}
              >
                Clear draft
              </Button>
            )}
            <Button type="submit" className="primary cursor-pointer" disabled={disabled}>
              Review target
            </Button>
          </Flex>
        </form>
      )}
      {saved && maker.own && (
        <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
          <h2 className="text-base font-semibold">Original request</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Status" help="The locally retained stage.">
              {saved.phase === 'SUBMITTING' ? 'Outcome unconfirmed' : saved.phase}
            </DetailRow>
            <DetailRow
              label="Target identity"
              help="The requested transport target ID, or an owner-allocated identity."
            >
              {saved.candidate.resourceId ? (
                <CopyValue value={saved.candidate.resourceId} label="target ID" />
              ) : (
                'Allocate a new target ID'
              )}
            </DetailRow>
            <DetailRow label="Reason" help="The reviewed reason.">
              <span className="whitespace-pre-wrap break-words">{saved.candidate.reason}</span>
            </DetailRow>
            {saved.operationId && (
              <DetailRow label="Operation" help="The original owner operation.">
                <CopyValue value={saved.operationId} label="operation ID" />
              </DetailRow>
            )}
            {saved.completion && (
              <DetailRow label="Operation result" help="The terminal owner result.">
                {saved.completion.state} / {saved.completion.truthState}
              </DetailRow>
            )}
            {saved.completion?.targetState && (
              <DetailRow
                label="Target readback"
                help="The target state and revision at reconciliation."
              >
                {saved.completion.targetState} / revision {saved.completion.targetRevision}
              </DetailRow>
            )}
          </dl>
          {saved.phase === 'PREPARED' && (
            <>
              <Text className="mt-4 text-sm text-[var(--ui-muted)]">
                The review has a limited lifetime, which can vary with deployment settings. The
                owner checks its validity at submission.
              </Text>
              {!readerSetupReviewFresh(saved.preparedAt) && (
                <Text role="alert" className="mt-2 text-sm text-[var(--ui-warning)]">
                  This review may have expired. Retain it and prepare a new review.
                </Text>
              )}
              <Flex className="mt-5 justify-end gap-2">
                <Button
                  variant="outline"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  onClick={() => void archive()}
                >
                  Retain and start over
                </Button>
                <Button
                  className="primary cursor-pointer"
                  disabled={
                    maker.busy ||
                    maker.lease.state !== 'held' ||
                    !readerSetupReviewFresh(saved.preparedAt)
                  }
                  onClick={() => void maker.submit()}
                >
                  Record reviewed target
                </Button>
              </Flex>
            </>
          )}
          {saved.phase === 'SUBMITTING' && (
            <>
              <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
                {saved.operationId
                  ? 'The original operation may still be running. Check it before another attempt.'
                  : 'The original response did not include an operation ID. It remains saved; do not submit another request.'}
              </Text>
              {saved.operationId && (
                <Flex className="mt-4 justify-end">
                  <Button
                    variant="outline"
                    disabled={maker.busy || maker.lease.state !== 'held'}
                    onClick={() => void maker.check()}
                  >
                    Check original
                  </Button>
                </Flex>
              )}
            </>
          )}
          {saved.phase === 'COMPLETE' && (
            <Flex className="mt-4 justify-end gap-3">
              {saved.completion?.resourceRef && saved.completion.state === 'SUCCEEDED' && (
                <Link
                  href={`/targets/${saved.completion.resourceRef.slice(-36)}`}
                  className="inline-flex items-center gap-1 text-sm text-[var(--ui-link)]"
                >
                  View target <ArrowRight size={15} />
                </Link>
              )}
              <Button
                variant="outline"
                disabled={maker.busy || maker.lease.state !== 'held'}
                onClick={() => void archive()}
              >
                Retain original and finish
              </Button>
            </Flex>
          )}
          <details className="mt-5 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-3 max-w-[1000px]">
              <DetailRow
                label="Request key"
                help="The original request key retained for reconciliation."
              >
                <CopyValue value={saved.requestKey} label="request key" />
              </DetailRow>
            </dl>
          </details>
        </section>
      )}
    </Box>
  );
}

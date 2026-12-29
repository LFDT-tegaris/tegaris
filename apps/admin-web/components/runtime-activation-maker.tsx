'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { loadTargetRecord } from '../lib/event-targets';
import { readerSetupReviewFresh } from '../lib/reader-setup';
import {
  readRuntimeActivationDraft,
  readRuntimeActivationOriginal,
  runtimeActivationDraftKey,
} from '../lib/runtime-activation-setup';
import { useRuntimeActivationSetup } from '../lib/use-runtime-activation-setup';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';

export function RuntimeActivationMaker({ id }: { id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Target']} status="Loading workspace…" />;
  if (
    !actor.success ||
    session.data?.contextMode !== 'PARTICIPANT' ||
    !z.uuidv7().safeParse(id).success
  )
    return (
      <Box className="state">
        <h2>Workspace unavailable</h2>
        <p>Use a valid target in an authenticated Participant context.</p>
      </Box>
    );
  return <Scoped key={`${actorKey(session.data).join(':')}:${id}`} actor={actor.data} id={id} />;
}
function Scoped({ actor, id }: { actor: SimulationActor; id: string }) {
  const maker = useRuntimeActivationSetup(actor, id),
    [reason, setReason] = useState(''),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading'),
    [invalid, setInvalid] = useState(false);
  const query = useQuery({
    queryKey: [
      'runtime-activation-target',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    queryFn: ({ signal }) => loadTargetRecord(actor, id, signal),
    refetchOnWindowFocus: false,
  });
  useEffect(() => {
    try {
      const draft = readRuntimeActivationDraft();
      if (draft && (!sameSimulationActor(draft.actor, actor) || draft.targetId !== id)) {
        setDraftStatus('blocked');
        return;
      }
      if (draft) setReason(draft.reason);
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
    id,
  ]);
  function change(value: string) {
    setReason(value);
    setInvalid(false);
    try {
      const current = readRuntimeActivationDraft();
      if (current && (!sameSimulationActor(current.actor, actor) || current.targetId !== id))
        throw Error('Other draft');
      if (!value) localStorage.removeItem(runtimeActivationDraftKey);
      else
        localStorage.setItem(
          runtimeActivationDraftKey,
          JSON.stringify({ actor, targetId: id, reason: value }),
        );
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (readRuntimeActivationOriginal() === null && readRuntimeActivationDraft() === null)
        setReason('');
    } catch {
      setDraftStatus('blocked');
    }
  }
  const saved = maker.saved,
    disabled =
      draftStatus !== 'ready' ||
      maker.lease.state !== 'held' ||
      maker.busy ||
      query.isLoading ||
      query.isError;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/targets/${id}`}>Runtime target</BackLink>
      <h1>Refresh runtime activation</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the current owner-derived generation and request activation. Submission, owner state
        and effective access are separate.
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
          A saved draft belongs to another workspace or target. It remains unchanged.
        </Text>
      )}
      {maker.loaded && (saved === undefined || (saved && !maker.own)) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved activation needs attention in its original session and target.
        </Text>
      )}
      {query.isLoading ? (
        <DetailsSkeleton labels={['Owner state', 'Revision']} status="Loading target…" />
      ) : query.isError ? (
        <Box className="state mt-5">
          <h2>Target unavailable</h2>
          <p>Read the target before preparing activation.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        query.data && (
          <dl className="mt-5 max-w-[1000px]">
            <DetailRow label="Target" help="The exact runtime target.">
              <CopyValue value={query.data.targetId} label="target ID" />
            </DetailRow>
            <DetailRow label="Owner state" help="The state recorded by the target owner.">
              <StatusBadge label={query.data.state} />
            </DetailRow>
            <DetailRow label="Revision" help="The target owner's current revision.">
              {query.data.revision}
            </DetailRow>
          </dl>
        )
      )}
      {maker.loaded && saved === null && (
        <form
          className="mt-7"
          onSubmit={(e) => {
            e.preventDefault();
            if (!reason.trim()) {
              setInvalid(true);
              return;
            }
            void maker.prepare({ actor, targetId: id, reason });
          }}
        >
          <h2 className="text-base font-semibold">Request details</h2>
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={reason}
            disabled={disabled}
            onChange={(e) => change(e.target.value)}
          />
          {invalid && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Enter a reason for this request.
            </Text>
          )}
          <Flex className="justify-end gap-2">
            {reason && (
              <Button
                type="button"
                variant="outline"
                disabled={disabled}
                onClick={() => change('')}
              >
                Clear draft
              </Button>
            )}
            <Button type="submit" className="primary cursor-pointer" disabled={disabled}>
              Review activation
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
            <DetailRow label="Target" help="The exact reviewed target.">
              <CopyValue value={saved.candidate.targetRef} label="target ID" />
            </DetailRow>
            <DetailRow label="Expected revision" help="The target revision bound to this request.">
              {saved.candidate.expectedRevision}
            </DetailRow>
            <DetailRow
              label="Candidate generation"
              help="The owner-derived proposed generation; this is not proof of activation."
            >
              <CopyValue
                value={saved.candidate.replacementDigest}
                label="candidate generation digest"
              />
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
                This review has a limited lifetime. The owner checks current prerequisites at
                submission.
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
                  Submit reviewed activation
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
            <Flex className="mt-4 justify-end">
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

'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  projectionDraft,
  projectionSetupDraftKey,
  readProjectionDraft,
  readProjectionOriginal,
} from '../lib/projection-setup';
import { readerSetupReviewFresh } from '../lib/reader-setup';
import { useProjectionSetup, readProjection } from '../lib/use-projection-setup';
import { readReaderSource } from '../lib/use-reader-admission';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';

type Kind = 'projections' | 'projection-validation';
type Draft = z.infer<typeof projectionDraft>;
export function ProjectionSetupMaker({ kind, id }: { kind: Kind; id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Request']} status="Loading workspace…" />;
  if (
    !actor.success ||
    session.data?.contextMode !== 'PARTICIPANT' ||
    !z.uuidv7().safeParse(id).success
  )
    return (
      <Box className="state">
        <h2>Workspace unavailable</h2>
        <p>Use a valid record in an authenticated Participant context.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${kind}:${id}`}
      actor={actor.data}
      kind={kind}
      id={id}
    />
  );
}
function Scoped({ actor, kind, id }: { actor: SimulationActor; kind: Kind; id: string }) {
  const maker = useProjectionSetup(actor, kind, id),
    [planDigest, setPlanDigest] = useState(''),
    [reason, setReason] = useState(''),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading'),
    [invalid, setInvalid] = useState(false);
  const query = useQuery({
    queryKey: [
      'projection-setup-owner',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      kind,
      id,
    ],
    queryFn: async () =>
      kind === 'projections' ? await readReaderSource(actor, id) : await readProjection(actor, id),
    refetchOnWindowFocus: false,
  });
  useEffect(() => {
    try {
      const draft = readProjectionDraft();
      if (
        draft &&
        (!sameSimulationActor(draft.actor, actor) || draft.kind !== kind || draft.resourceId !== id)
      ) {
        setDraftStatus('blocked');
        return;
      }
      if (draft) {
        setPlanDigest(draft.planDigest);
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
    kind,
    id,
  ]);
  function change(digest: string, nextReason: string) {
    setPlanDigest(digest);
    setReason(nextReason);
    setInvalid(false);
    try {
      const current = readProjectionDraft();
      if (
        current &&
        (!sameSimulationActor(current.actor, actor) ||
          current.kind !== kind ||
          current.resourceId !== id)
      )
        throw Error('Other draft');
      if (!digest && !nextReason) localStorage.removeItem(projectionSetupDraftKey);
      else
        localStorage.setItem(
          projectionSetupDraftKey,
          JSON.stringify({ actor, kind, resourceId: id, planDigest: digest, reason: nextReason }),
        );
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (readProjectionOriginal() === null && readProjectionDraft() === null) {
        setPlanDigest('');
        setReason('');
      }
    } catch {
      setDraftStatus('blocked');
    }
  }
  const saved = maker.saved,
    plan = query.data && 'planDigest' in query.data ? query.data : undefined,
    source = query.data && 'methodProfileDigest' in query.data ? query.data : undefined;
  const baseDisabled =
    draftStatus !== 'ready' ||
    maker.lease.state !== 'held' ||
    maker.busy ||
    query.isLoading ||
    query.isError;
  const planMismatch =
    kind === 'projection-validation' && !!planDigest && !!plan && planDigest !== plan.planDigest;
  const disabled = baseDisabled || planMismatch;
  function submitDraft(e: React.FormEvent) {
    e.preventDefault();
    const digest = kind === 'projection-validation' ? (plan?.planDigest ?? '') : planDigest.trim();
    if (
      !/^sha256:[0-9a-f]{64}$/u.test(digest) ||
      !reason.trim() ||
      (kind === 'projection-validation' && (!plan || plan.state === 'RETIRED'))
    ) {
      setInvalid(true);
      return;
    }
    const raw: Draft = { actor, kind, resourceId: id, planDigest: digest, reason };
    change(digest, reason);
    void maker.prepare(raw);
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink
        href={
          kind === 'projections' ? `/facts/sources/source/${id}` : `/facts/sources/projection/${id}`
        }
      >
        {kind === 'projections' ? 'Fact source' : 'Fact projection'}
      </BackLink>
      <h1>{kind === 'projections' ? 'Prepare data view' : 'Validate data view'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        {kind === 'projections'
          ? 'Create a candidate projection for this reader. Validation and runtime adoption are separate.'
          : 'Request validation of the exact current plan. A successful request does not establish runtime adoption.'}
      </Text>
      {maker.message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {maker.message}
        </Text>
      )}
      {maker.lease.state === 'unavailable' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate this setup.
        </Text>
      )}
      {maker.lease.state === 'busy' && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Reader or data-view setup is open in another new-UI tab.
        </Text>
      )}
      {draftStatus === 'blocked' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved draft belongs to another workspace or record. It remains unchanged.
        </Text>
      )}
      {maker.loaded && (saved === undefined || (saved && !maker.own)) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved setup needs attention in its original session and record.
        </Text>
      )}
      {query.isLoading ? (
        <DetailsSkeleton labels={['State', 'Revision']} status="Loading setup record…" />
      ) : query.isError ? (
        <Box className="state mt-5">
          <h2>Record unavailable</h2>
          <p>Read the original owner record before preparing this request.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        <dl className="mt-5 max-w-[1000px]">
          <DetailRow
            label={source ? 'Reader' : 'Data view'}
            help="The exact owner record used for this request."
          >
            <CopyValue value={`urn:openpc:resource:${id}`} label="resource ID" />
          </DetailRow>
          <DetailRow label="State" help="The owner's current state.">
            {query.data?.state}
          </DetailRow>
          {plan && (
            <>
              <DetailRow label="Readiness" help="The plan owner's current readiness.">
                {plan.readiness}
              </DetailRow>
              <DetailRow label="Revision" help="The revision used for validation.">
                {plan.revision}
              </DetailRow>
              <DetailRow label="Plan digest" help="The exact plan artifact used for validation.">
                <CopyValue value={plan.planDigest} label="plan digest" />
              </DetailRow>
            </>
          )}
        </dl>
      )}
      {maker.loaded && saved === null && (
        <form className="mt-7" onSubmit={submitDraft}>
          <h2 className="text-base font-semibold">Request details</h2>
          {kind === 'projections' && (
            <FloatingInput
              label="Data view artifact digest"
              required
              value={planDigest}
              disabled={disabled}
              onChange={(e) => change(e.target.value, reason)}
            />
          )}
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={reason}
            disabled={disabled}
            onChange={(e) =>
              change(
                kind === 'projection-validation' ? (plan?.planDigest ?? '') : planDigest,
                e.target.value,
              )
            }
          />
          {planMismatch && (
            <Text role="alert" className="text-sm text-[var(--ui-warning)]">
              The saved draft refers to an earlier plan digest. Clear it before preparing a new
              request.
            </Text>
          )}
          {invalid && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Enter a valid sha256 digest and reason, and use a current non-retired plan.
            </Text>
          )}
          <Flex className="justify-end gap-2">
            {(planDigest || reason) && (
              <Button
                type="button"
                variant="outline"
                disabled={baseDisabled}
                onClick={() => change('', '')}
              >
                Clear draft
              </Button>
            )}
            <Button type="submit" className="primary cursor-pointer" disabled={disabled}>
              Review setup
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
              label={saved.fields.kind === 'projections' ? 'Reader' : 'Data view'}
              help="The exact reviewed resource."
            >
              <CopyValue
                value={
                  saved.fields.kind === 'projections'
                    ? saved.fields.indexerProfileId
                    : saved.fields.targetRef
                }
                label="resource ID"
              />
            </DetailRow>
            {saved.fields.kind === 'projection-validation' && (
              <DetailRow
                label="Expected revision"
                help="The exact plan revision bound to this request."
              >
                {saved.fields.expectedRevision}
              </DetailRow>
            )}
            <DetailRow label="Plan digest" help="The exact reviewed plan artifact.">
              <CopyValue
                value={
                  saved.fields.kind === 'projections'
                    ? saved.fields.planDigest
                    : saved.fields.inputDigest
                }
                label="plan digest"
              />
            </DetailRow>
            <DetailRow label="Reason" help="The reviewed reason.">
              <span className="whitespace-pre-wrap break-words">{saved.fields.reason}</span>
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
            {saved.completion?.planState && (
              <DetailRow
                label="Plan readback"
                help="The plan state and readiness at reconciliation."
              >
                {saved.completion.planState} / {saved.completion.readiness} / revision{' '}
                {saved.completion.revision}
              </DetailRow>
            )}
          </dl>
          {saved.phase === 'PREPARED' && (
            <>
              <Text className="mt-4 text-sm text-[var(--ui-muted)]">
                The owner checks this limited-lifetime review when submitted.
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
                  Submit reviewed setup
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
                  href={`/facts/sources/projection/${saved.completion.resourceRef.slice(-36)}`}
                  className="inline-flex items-center gap-1 text-sm text-[var(--ui-link)]"
                >
                  View data view <ArrowRight size={15} />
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

'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  readReaderSetupDraft,
  readReaderSetupOriginal,
  readerSetupDraftKey,
  readerSetupFields,
  readerSetupReviewFresh,
  type ReaderSetupDraftFields,
} from '../lib/reader-setup';
import { useReaderSetup } from '../lib/use-reader-setup';
import { FloatingChakraSelect } from './chakra-select';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';
const empty: ReaderSetupDraftFields = {
  engine: '',
  engineVersion: '',
  methodProfileDigest: '',
  reason: '',
};
export function ReaderSetupMaker() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Request']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before preparing a reader.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const maker = useReaderSetup(actor),
    [fields, setFields] = useState<ReaderSetupDraftFields>(empty),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading'),
    [invalid, setInvalid] = useState(false);
  useEffect(() => {
    try {
      const value = readReaderSetupDraft();
      if (value && !sameSimulationActor(value.actor, actor)) {
        setDraftStatus('blocked');
        return;
      }
      if (value)
        setFields({
          engine: value.engine,
          engineVersion: value.engineVersion,
          methodProfileDigest: value.methodProfileDigest,
          reason: value.reason,
        });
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
  function change(next: ReaderSetupDraftFields) {
    setFields(next);
    setInvalid(false);
    try {
      const current = readReaderSetupDraft();
      if (current && !sameSimulationActor(current.actor, actor))
        throw Error('Draft belongs to another workspace');
      if (Object.values(next).every((value) => !value))
        localStorage.removeItem(readerSetupDraftKey);
      else localStorage.setItem(readerSetupDraftKey, JSON.stringify({ actor, ...next }));
      const stored = readReaderSetupDraft();
      if (
        Object.values(next).some(Boolean)
          ? !stored ||
            !sameSimulationActor(stored.actor, actor) ||
            stored.engine !== next.engine ||
            stored.engineVersion !== next.engineVersion ||
            stored.methodProfileDigest !== next.methodProfileDigest ||
            stored.reason !== next.reason
          : !!stored
      )
        throw Error('Draft not retained');
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (readReaderSetupOriginal() === null && readReaderSetupDraft() === null) setFields(empty);
    } catch {
      setDraftStatus('blocked');
    }
  }
  const saved = maker.saved;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/facts/sources">Fact sources</BackLink>
      <h1>Prepare chain reader</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Register a candidate reader profile. Admission and qualification are separate steps.
      </Text>
      {maker.message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {maker.message}
        </Text>
      )}
      {maker.lease.state === 'unavailable' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate reader setup.
        </Text>
      )}
      {maker.lease.state === 'busy' && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Reader setup or admission is open in another new-UI tab.
        </Text>
      )}
      {draftStatus === 'blocked' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved draft could not be opened safely in this workspace. It remains unchanged.
        </Text>
      )}
      {maker.loaded && (saved === undefined || (saved && !maker.own)) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved reader setup needs attention in its original session and workspace.
        </Text>
      )}
      {maker.loaded && saved === null && (
        <form
          className="mt-7"
          onSubmit={(event) => {
            event.preventDefault();
            const parsed = readerSetupFields.safeParse({
              engine: fields.engine,
              engineVersion: fields.engineVersion.trim(),
              methodProfileDigest: fields.methodProfileDigest.trim(),
              reason: fields.reason.trim(),
            });
            if (!parsed.success) {
              setInvalid(true);
              return;
            }
            void maker.prepare(fields);
          }}
        >
          <h2 className="text-base font-semibold">Reader details</h2>
          <div className="grid gap-x-4 md:grid-cols-2">
            <div className="my-4">
              <FloatingChakraSelect
                label="Reader engine"
                placeholder="Select an engine"
                required
                value={fields.engine}
                disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
                onChange={(engine) => change({ ...fields, engine })}
                options={[
                  { value: 'CLIENT_INDEXER', label: 'Client indexer' },
                  { value: 'EXTERNAL_ENGINE_ADAPTER', label: 'External engine adapter' },
                ]}
              />
            </div>
            <FloatingInput
              label="Engine version"
              required
              value={fields.engineVersion}
              disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
              onChange={(event) => change({ ...fields, engineVersion: event.target.value })}
            />
            <div className="md:col-span-2">
              <FloatingInput
                label="Reader profile digest"
                required
                value={fields.methodProfileDigest}
                disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
                onChange={(event) => change({ ...fields, methodProfileDigest: event.target.value })}
              />
              <FloatingTextarea
                label="Reason"
                required
                maxLength={1024}
                value={fields.reason}
                disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
                onChange={(event) => change({ ...fields, reason: event.target.value })}
              />
            </div>
          </div>
          {invalid && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Select an engine, enter a semantic version, a sha256 digest and a reason.
            </Text>
          )}
          <Flex className="justify-end gap-2">
            {Object.values(fields).some(Boolean) && (
              <Button
                type="button"
                variant="outline"
                disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
                onClick={() => change(empty)}
              >
                Clear draft
              </Button>
            )}
            <Button
              type="submit"
              className="primary cursor-pointer"
              disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
            >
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
            <DetailRow label="Engine" help="The reviewed engine and version.">
              {saved.candidate.engine} {saved.candidate.engineVersion}
            </DetailRow>
            <DetailRow label="Profile digest" help="The reviewed reader profile artifact.">
              <CopyValue
                value={saved.candidate.methodProfileDigest}
                label="reader profile digest"
              />
            </DetailRow>
            <DetailRow label="Reason" help="The reviewed reason.">
              <span className="whitespace-pre-wrap break-words">{saved.candidate.reason}</span>
            </DetailRow>
            {saved.operationId && (
              <DetailRow label="Operation" help="The original operation ID returned by the owner.">
                <CopyValue value={saved.operationId} label="operation ID" />
              </DetailRow>
            )}
            {saved.completion && (
              <DetailRow label="Operation result" help="The terminal owner state and truth state.">
                {saved.completion.state} / {saved.completion.truthState}
              </DetailRow>
            )}
            {saved.completion?.readerState && (
              <DetailRow
                label="Reader readback"
                help="The reader state recorded at reconciliation."
              >
                {saved.completion.readerState} / revision {saved.completion.readerRevision}
              </DetailRow>
            )}
          </dl>
          {saved.phase === 'PREPARED' && (
            <>
              <Text className="mt-4 text-sm text-[var(--ui-muted)]">
                The review has a limited lifetime. The owner checks its validity when submitted.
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
                  href={`/facts/sources/source/${saved.completion.resourceRef.slice(-36)}`}
                  className="inline-flex items-center gap-1 text-sm text-[var(--ui-link)]"
                >
                  View reader <ArrowRight size={15} />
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

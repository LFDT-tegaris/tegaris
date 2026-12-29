'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { eventPolicyWithdrawalVersionDraftSchema } from '../../../services/module-registry/src/event-policy-contract';
import { nextEventVersion } from '../lib/workbench-shared/components/event-policy/authoring-seed';
import type { AuthorizedAction } from '../lib/openpc-ui-shell';
import { useEventVersionCommand } from '../lib/event-authoring-ownership';
import {
  loadEventAuthoringBases,
  loadEventAuthoringSource,
  verifyEventAuthoringSource,
} from '../lib/event-authoring-data';
import type { SimulationActor } from '../lib/event-simulation';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { CursorPagination } from './data-table';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import Link from 'next/link';

type Base = Awaited<ReturnType<typeof loadEventAuthoringBases>>['items'][number];
export function EventWithdrawal({
  actor,
  action,
  available,
  recheck,
  sourceVersion,
  sourcePolicy,
}: {
  actor: SimulationActor;
  action?: AuthorizedAction;
  available(): boolean;
  recheck(): Promise<void>;
  sourceVersion: string;
  sourcePolicy: string;
}) {
  const command = useEventVersionCommand(actor, action, available, 'held');
  const scope = [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const [cursor, setCursor] = useState<string>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const [base, setBase] = useState<Base>();
  const [version, setVersion] = useState<string>();
  const [reason, setReason] = useState(
    'Withdraw this event contribution while preserving peer policies and PTV.',
  );
  const [review, setReview] = useState(false);
  const [preparing, setPreparing] = useState(false);
  const [message, setMessage] = useState('');
  const source = useQuery({
    queryKey: ['event-withdrawal-source', ...scope, sourceVersion, sourcePolicy],
    queryFn: ({ signal }) => loadEventAuthoringSource(actor, sourceVersion, sourcePolicy, signal),
    retry: false,
    staleTime: 30_000,
  });
  const bases = useQuery({
    queryKey: ['event-withdrawal-bases', ...scope, cursor],
    queryFn: ({ signal }) => loadEventAuthoringBases(actor, signal, cursor),
    enabled: !!source.data && source.data.kind === 'UPSERT' && source.data.events.length > 0,
    retry: false,
    staleTime: 30_000,
  });
  if (
    command.loaded &&
    command.intent &&
    (source.isError ||
      bases.isError ||
      (source.data && (source.data.kind !== 'UPSERT' || source.data.events.length === 0)))
  )
    return (
      <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5">
        <h2>Original withdrawal request</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          {command.status ||
            'The original request remains saved. Source details are temporarily unavailable.'}
        </Text>
        <Flex className="mt-4 justify-end gap-2">
          {command.intent.outcome === 'UNKNOWN' ? (
            <Button
              className="secondary"
              disabled={command.busy}
              onClick={() => void command.send()}
            >
              Check original request
            </Button>
          ) : null}
          {command.intent.outcome === 'ACCEPTED' && command.intent.versionRef ? (
            <Link
              className="secondary"
              href={`/events/${sourcePolicy}/versions/${command.intent.versionRef.slice(-36)}`}
            >
              Open saved version
            </Link>
          ) : null}
          {command.intent.outcome === 'REJECTED' ? (
            <Button className="secondary" onClick={() => command.beginNext()}>
              Acknowledge rejection
            </Button>
          ) : null}
        </Flex>
      </Box>
    );
  if (!command.loaded || source.isLoading || bases.isLoading)
    return (
      <DetailsSkeleton
        labels={['Original version', 'Policy composition', 'Original request']}
        status="Checking the withdrawal source…"
      />
    );
  if (source.data?.kind === 'UPSERT' && source.data.events.length === 0)
    return (
      <Box className="state">
        <h2>No event contribution to withdraw</h2>
        <p>The owner returned no event rules in this version.</p>
        <Link className="secondary" href={`/events/${sourcePolicy}/versions/${sourceVersion}`}>
          Open original version
        </Link>
      </Box>
    );
  if (
    source.isError ||
    bases.isError ||
    !source.data ||
    !bases.data ||
    source.data.kind !== 'UPSERT'
  )
    return (
      <Box className="state">
        <h2>Withdrawal source unavailable</h2>
        <p>Reload the original event version and policy compositions before continuing.</p>
        <Button
          className="secondary"
          onClick={() => {
            void source.refetch();
            void bases.refetch();
          }}
        >
          Check again
        </Button>
      </Box>
    );
  const original = source.data;
  const basePage = bases.data;
  const selectedVersion = version ?? nextEventVersion(original.semanticVersion);
  const parsed = base
    ? eventPolicyWithdrawalVersionDraftSchema.safeParse({
        policySetId: original.policySetId,
        semanticVersion: selectedVersion,
        reason,
        eventWithdrawal: {
          sourcePolicyVersionId: original.policyVersionId,
          predecessor: {
            generationId: base.generationId,
            generationDigest: base.generationDigest,
            policyVersionId: base.policyVersionId,
          },
        },
      })
    : undefined;
  const frozen =
    !available() ||
    !action ||
    command.busy ||
    preparing ||
    Boolean(command.intent) ||
    source.isFetching ||
    bases.isFetching;
  async function submit() {
    if (!parsed?.success || !base || !available() || preparing) return;
    setPreparing(true);
    setMessage('');
    try {
      await recheck();
      const [freshSource, freshBases] = await Promise.all([
        verifyEventAuthoringSource(actor, original, AbortSignal.timeout(15_000)),
        bases.refetch(),
      ]);
      if (
        freshSource.kind !== 'UPSERT' ||
        freshSource.events.length === 0 ||
        freshBases.isError ||
        !freshBases.data?.items.some(
          (item) =>
            item.generationId === base.generationId &&
            item.generationDigest === base.generationDigest &&
            item.policyVersionId === base.policyVersionId,
        ) ||
        !available()
      )
        throw Error('Source or composition changed');
      await command.send(parsed.data, {
        policyName: 'Event contribution withdrawal',
        roleName: original.roleName ?? original.roleId,
        contractName: original.metadata.contractName ?? 'Stored contract binding',
        address: original.metadata.contractAddress ?? original.runtimeBindingId,
        chainId: original.metadata.chainId ?? 'Historical binding',
        events: original.events.map((event) => event.signature),
      });
    } catch {
      setMessage(
        'The original version, composition or authority could not be verified. Nothing new was submitted.',
      );
    } finally {
      setPreparing(false);
    }
  }
  const options = basePage.items.map((item) => ({
    value: item.generationId,
    label: `${item.name} · Version ${item.semanticVersion}`,
  }));
  if (base && !options.some((item) => item.value === base.generationId))
    options.push({
      value: base.generationId,
      label: `${base.name} · Version ${base.semanticVersion}`,
    });
  return (
    <Box className="max-w-[1100px]">
      <Box className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        This creates an immutable version that removes the selected event contribution from the
        exact composition. Simulation, independent approval and activation follow separately.
      </Box>
      {command.intent ? (
        <Box className="mb-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5">
          <Flex className="items-center gap-2">
            <Text className="font-semibold">Original withdrawal request</Text>
            <StatusBadge label={command.intent.outcome} />
          </Flex>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {command.status || 'The original request remains saved until its outcome is checked.'}
          </Text>
          <Flex className="mt-4 justify-end gap-2">
            {command.intent.outcome === 'UNKNOWN' ? (
              <Button
                className="secondary"
                disabled={command.busy}
                onClick={() => void command.send()}
              >
                Check original request
              </Button>
            ) : null}
            {command.intent.outcome === 'REJECTED' ? (
              <Button
                className="secondary"
                disabled={command.busy}
                onClick={() => {
                  if (command.beginNext()) {
                    setReview(false);
                    setMessage(
                      'The rejected request was acknowledged. Review the details before a new request.',
                    );
                  }
                }}
              >
                Acknowledge rejection
              </Button>
            ) : null}
            {command.intent.outcome === 'ACCEPTED' && command.intent.versionRef ? (
              <Link
                className="secondary"
                href={`/events/${sourcePolicy}/versions/${command.intent.versionRef.slice(-36)}`}
              >
                Open saved version
              </Link>
            ) : null}
          </Flex>
        </Box>
      ) : null}
      <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <h2>{review ? 'Review withdrawal' : 'Withdrawal details'}</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Original version {original.semanticVersion} · {original.roleName ?? original.roleId} ·{' '}
          {original.metadata.contractName ?? 'Contract binding'}
        </Text>
        <Flex className="mt-4 items-center">
          <Text className="text-xs text-[var(--ui-muted)]">Stored compositions</Text>
          <CursorPagination
            canPrevious={history.length > 0}
            canNext={Boolean(basePage.nextCursor)}
            busy={bases.isFetching}
            onPrevious={() => {
              setBase(undefined);
              setCursor(history.at(-1));
              setHistory(history.slice(0, -1));
            }}
            onNext={() => {
              setHistory([...history, cursor]);
              setBase(undefined);
              setCursor(basePage.nextCursor ?? undefined);
            }}
          />
        </Flex>
        <FloatingChakraSelect
          label="Composition to preserve"
          required
          placeholder="Choose a composition"
          value={base?.generationId ?? ''}
          disabled={frozen || review}
          options={options}
          onChange={(id) => setBase(basePage.items.find((item) => item.generationId === id))}
        />
        <div className="grid gap-x-4 md:grid-cols-2">
          <FloatingInput
            label="Withdrawal version"
            required
            value={selectedVersion}
            disabled={frozen || review}
            onChange={(event) => setVersion(event.target.value)}
          />
          <FloatingInput
            label="Reason"
            required
            maxLength={1024}
            value={reason}
            disabled={frozen || review}
            onChange={(event) => setReason(event.target.value)}
          />
        </div>
        {review ? (
          <Text className="mt-3 text-sm text-[var(--ui-muted)]">
            Remove the original role and contract contribution while retaining other contributions
            in the selected composition. This does not immediately change runtime access.
          </Text>
        ) : null}
        {message ? (
          <Text role="status" className="mt-3 text-sm text-[var(--ui-error)]">
            {message}
          </Text>
        ) : null}
        <Flex className="mt-6 justify-end gap-3">
          {review ? (
            <Button className="secondary" disabled={frozen} onClick={() => setReview(false)}>
              Edit details
            </Button>
          ) : null}
          <Button
            className="primary"
            disabled={frozen || !parsed?.success || !reason.trim()}
            onClick={() => (review ? void submit() : setReview(true))}
          >
            {review ? 'Create withdrawal version' : 'Review withdrawal'}
          </Button>
        </Flex>
      </Box>
    </Box>
  );
}

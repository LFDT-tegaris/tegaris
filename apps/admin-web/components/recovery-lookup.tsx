'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import {
  recoveryCaseReadback,
  recoveryQualification,
} from '../lib/workbench-shared/lib/recovery-workflow';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';
import { RecoveryTabs } from './recovery-reviews';
export function RecoveryLookup() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data),
    [kind, setKind] = useState<'case' | 'executor'>('case'),
    [input, setInput] = useState(''),
    [selection, setSelection] = useState<{ kind: 'case' | 'executor'; id: string }>(),
    [error, setError] = useState('');
  const query = useQuery({
    queryKey: ['recovery-lookup', ...actorKey(session.data), selection?.kind, selection?.id],
    enabled: actor.success && !!selection,
    refetchOnWindowFocus: false,
    retry: false,
    queryFn: async ({ signal }) => {
      if (!actor.success || !selection) throw Error('Context unavailable');
      const params = new URLSearchParams(
        selection.kind === 'case'
          ? { read: 'resource', recoveryId: selection.id }
          : { read: 'resource', principalId: selection.id },
      );
      const response = await fetch(`/api/v1/ui/recovery-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const body = z
        .object({
          actor: simulationActor,
          recovery: recoveryCaseReadback.optional(),
          qualification: recoveryQualification.optional(),
        })
        .parse(response.ok ? await response.json() : undefined);
      if (!sameSimulationActor(actor.data, body.actor)) throw Error('Context changed');
      const effect = selection.kind === 'case' ? body.recovery?.effect : body.qualification?.effect;
      if (
        !effect ||
        effect.participantId !== actor.data.participantId ||
        effect.privacyDomainId !== actor.data.privacyDomainId ||
        ('recoveryId' in effect ? effect.recoveryId : effect.principalId) !== selection.id
      )
        throw Error('Selection changed');
      await verifySessionActor(actor.data, 'PARTICIPANT', signal);
      return effect;
    },
  });
  const value = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Account recovery</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Read an exact recovery case or executor qualification.
          </Text>
        </Box>
        <Link className="primary" href="/account-recovery/manage">
          Prepare transition
        </Link>
      </Flex>
      <RecoveryTabs selected="records" />
      <form
        className="mt-6 max-w-[650px]"
        onSubmit={(event) => {
          event.preventDefault();
          const id = input.trim().replace(/^urn:openpc:resource:/u, '');
          if (!z.uuid().safeParse(id).success) {
            setError('Enter the exact UUID or resource reference.');
            setSelection(undefined);
            return;
          }
          setError('');
          if (selection?.id === id && selection.kind === kind) void query.refetch();
          else setSelection({ kind, id });
        }}
      >
        <FloatingChakraSelect
          label="Record type"
          placeholder="Choose a record"
          value={kind}
          options={[
            { value: 'case', label: 'Recovery case' },
            { value: 'executor', label: 'Recovery executor' },
          ]}
          onChange={(value) => {
            if (value === 'case' || value === 'executor') {
              setKind(value);
              setInput('');
              setSelection(undefined);
              setError('');
            }
          }}
        />
        <FloatingInput
          label={kind === 'case' ? 'Recovery case ID' : 'Executor principal ID'}
          required
          value={input}
          onChange={(event) => {
            setInput(event.target.value);
            setSelection(undefined);
            setError('');
          }}
        />
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary cursor-pointer" disabled={query.isFetching}>
            Read record
          </Button>
        </Flex>
      </form>
      {query.isFetching ? (
        <DetailsSkeleton labels={['Status', 'Reference']} status="Reading recovery record…" />
      ) : query.isError ? (
        <Box className="state">
          <h2>Recovery record unavailable</h2>
          <p>The owner could not provide this exact record in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        value && (
          <dl className="mt-6 max-w-[1000px]">
            <DetailRow label="Record" help="The selected owner record.">
              {'recoveryId' in value
                ? 'purpose' in value
                  ? 'Identity envelope signer repair case'
                  : 'Account recovery case'
                : 'Recovery executor'}
            </DetailRow>
            <DetailRow label="Status" help="The owner’s recorded state.">
              <StatusBadge label={value.state} />
            </DetailRow>
            {'recoveryId' in value ? (
              <>
                <DetailRow label="Expires" help="The recorded case expiry.">
                  {new Date(value.expiresAt).toLocaleString()}
                </DetailRow>
                <DetailRow label="Lease expired" help="The owner’s recorded lease observation.">
                  {value.leaseExpired ? 'Yes' : 'No'}
                </DetailRow>
                <DetailRow label="Post-review" help="The recorded post-recovery review state.">
                  {value.postReviewStatus}
                </DetailRow>
                <DetailRow label="Case ID" help="The owner identifier.">
                  <CopyValue value={value.recoveryId} label="case ID" />
                </DetailRow>
              </>
            ) : (
              <>
                <DetailRow
                  label="Qualification current"
                  help="The owner’s current qualification observation."
                >
                  {value.current ? 'Yes' : 'No'}
                </DetailRow>
                <DetailRow label="Principal" help="The executor principal identifier.">
                  <CopyValue value={value.principalId} label="principal ID" />
                </DetailRow>
                <DetailRow label="Credential" help="The credential bound to this qualification.">
                  <CopyValue value={value.credentialId} label="credential ID" />
                </DetailRow>
              </>
            )}
          </dl>
        )
      )}
      <Box className="mt-6 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        A record read does not itself grant recovery authority.
      </Box>
    </Box>
  );
}

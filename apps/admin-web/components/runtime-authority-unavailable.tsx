'use client';
import { BackLink } from './back-link';

import { Box, Button, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { runtimePublicationSchema } from '../lib/workbench-shared/lib/runtime-publication';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useRuntimeAuthorityLease } from '../lib/use-workflow-lease';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { useSession } from './session';

export function RuntimeAuthorityUnavailable({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (!z.uuidv7().safeParse(id).success)
    return (
      <Box className="state">
        <h2>Invalid target</h2>
      </Box>
    );
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Target']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
      </Box>
    );
  return (
    <Prepare
      key={`${id}:${actor.data.sessionId}:${actor.data.contextEpoch}`}
      id={id}
      actor={actor.data}
    />
  );
}

function Prepare({ id, actor }: { id: string; actor: z.infer<typeof simulationActor> }) {
  const key = `openpc:runtime-authority-attempt:v1:${id}`;
  const lease = useRuntimeAuthorityLease();
  const running = useRef(false);
  const [pending, setPending] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [publication, setPublication] = useState<z.infer<typeof runtimePublicationSchema>>();
  useEffect(() => {
    try {
      setPending(localStorage.getItem(key) !== null);
    } catch {
      setPending(true);
    }
  }, [key]);
  async function prepare() {
    if (pending || running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    let retained = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
      if (!lease.isHeld()) throw new Error('Preparation coordination lost');
      if (localStorage.getItem(key) !== null) throw new Error('Original exists');
      const original = JSON.stringify({ actor, targetRuntimeId: id });
      localStorage.setItem(key, original);
      retained = true;
      if (localStorage.getItem(key) !== original) throw new Error('Original not saved');
      setPending(true);
      const response = await fetch('/api/v1/ui/setup-workbench', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'PREPARE_RUNTIME_IDENTITY', targetRuntimeId: id, actor }),
      });
      const value = await response.json();
      const returnedActor = simulationActor.parse(value.actor);
      if (!response.ok || !sameSimulationActor(returnedActor, actor))
        throw new Error('Unconfirmed');
      const prepared = runtimePublicationSchema.parse(value.publication);
      await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
      if (!lease.isHeld() || localStorage.getItem(key) !== original) throw new Error('Unconfirmed');
      localStorage.removeItem(key);
      setPending(false);
      setPublication(prepared);
      setMessage(
        'Identity prepared the authority source. Delivery and runtime adoption are separate.',
      );
    } catch {
      try {
        setPending(localStorage.getItem(key) !== null);
      } catch {
        setPending(true);
      }
      setMessage(
        retained
          ? 'The original preparation could not be confirmed. Check Identity owner state before another attempt.'
          : 'Preparation could not start. Check the workspace and browser coordination before trying again.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/targets/${id}`}>Runtime target</BackLink>
      <h1>Prepare runtime authority</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Prepare current Identity authority for this target after assignments and wallet bindings are
        ready.
      </Text>
      <dl className="mt-6">
        <DetailRow label="Target" help="The exact runtime target.">
          <CopyValue value={id} label="target ID" />
        </DetailRow>
        {publication && (
          <>
            <DetailRow label="Snapshot" help="Identity source snapshot.">
              <CopyValue value={publication.snapshotId} label="snapshot ID" />
            </DetailRow>
            <DetailRow label="Manifest" help="Prepared authority digest.">
              <CopyValue value={publication.manifestDigest} label="manifest digest" />
            </DetailRow>
          </>
        )}
      </dl>
      {pending && (
        <Text role="status" className="mt-4">
          An earlier preparation is unconfirmed. Exact attempt recovery is not available yet; retain
          this record and consult the Identity owner before another attempt.
        </Text>
      )}
      {lease.state === 'unavailable' && (
        <Text role="status" className="mt-4">
          Preparation coordination is unavailable in this browser.
        </Text>
      )}
      {lease.state === 'busy' && (
        <Text role="status" className="mt-4">
          Preparation is open in another tab.
        </Text>
      )}
      {message && (
        <Text role="status" className="mt-4">
          {message}
        </Text>
      )}
      <Box className="mt-6 flex justify-end">
        <Button disabled={busy || pending || lease.state !== 'held'} onClick={() => void prepare()}>
          {busy ? 'Preparing…' : 'Prepare authority'}
        </Button>
      </Box>
    </Box>
  );
}

'use client';
import { Box } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import {
  platformMakerOriginal,
  platformMakerOriginalKey,
  platformMakerReviewKey,
  platformSavedMaker,
  samePlatformMakerActor,
  type PlatformMakerActor,
} from '../lib/platform-envelope-maker';
export function PlatformEnvelopeMakerNotice({
  actor,
  participantId,
}: {
  actor: PlatformMakerActor;
  participantId: string;
}) {
  const [status, setStatus] = useState<'none' | 'available' | 'foreign' | 'invalid'>('none');
  useEffect(() => {
    try {
      const a = localStorage.getItem(platformMakerReviewKey),
        b = localStorage.getItem(platformMakerOriginalKey);
      if (a === null && b === null) {
        setStatus('none');
        return;
      }
      const r = a !== null ? platformSavedMaker.parse(JSON.parse(a)) : null,
        p = b !== null ? platformMakerOriginal.parse(JSON.parse(b)) : null;
      const matches =
        (!r ||
          (samePlatformMakerActor(r.actor, actor) &&
            r.value.review.targetParticipantId === participantId)) &&
        (!p || (samePlatformMakerActor(p.actor, actor) && p.targetParticipantId === participantId));
      setStatus(matches ? 'available' : 'foreign');
    } catch {
      setStatus('invalid');
    }
  }, [actor, participantId]);
  if (status === 'none') return null;
  return (
    <Box
      role="status"
      className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]"
    >
      {status === 'available' ? (
        <>
          Saved envelope work requires your attention.{' '}
          <Link
            href={`/platform/participants/${participantId}/authority/create`}
            className="cursor-pointer text-[var(--ui-link)] underline"
          >
            Continue envelope work
          </Link>
          .
        </>
      ) : status === 'foreign' ? (
        'Saved envelope work belongs to another session or Participant and remains preserved.'
      ) : (
        'Saved envelope work cannot be read and remains preserved.'
      )}
    </Box>
  );
}

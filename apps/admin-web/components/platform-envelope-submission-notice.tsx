'use client';
import { Box } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { samePlatformMakerActor, type PlatformMakerActor } from '../lib/platform-envelope-maker';
import {
  originalSubmission,
  savedSubmission,
  submissionOriginalKey,
  submissionReviewKey,
  type SavedSubmission,
} from '../lib/platform-envelope-submission';

export function PlatformEnvelopeSubmissionNotice({
  actor,
  participantId,
}: {
  actor: PlatformMakerActor;
  participantId: string;
}) {
  const [review, setReview] = useState<SavedSubmission | null>();
  const [problem, setProblem] = useState(false);
  useEffect(() => {
    try {
      const a = localStorage.getItem(submissionReviewKey),
        b = localStorage.getItem(submissionOriginalKey);
      if (a === null && b === null) {
        setReview(null);
        setProblem(false);
        return;
      }
      const value = a !== null ? savedSubmission.parse(JSON.parse(a)) : null,
        original = b !== null ? originalSubmission.parse(JSON.parse(b)) : null;
      if (
        !value ||
        !samePlatformMakerActor(value.actor, actor) ||
        value.value.review.targetParticipantId !== participantId ||
        (original &&
          (!samePlatformMakerActor(original.actor, actor) ||
            original.targetParticipantId !== participantId ||
            original.envelopeId !== value.value.review.resourceId ||
            original.reservationId !== value.reservationId))
      ) {
        setProblem(true);
        setReview(null);
        return;
      }
      setProblem(false);
      setReview(value);
    } catch {
      setProblem(true);
      setReview(null);
    }
  }, [actor, participantId]);
  if (!problem && !review) return null;
  return (
    <Box
      role="status"
      className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]"
    >
      {review ? (
        <>
          Saved envelope submission needs your attention.{' '}
          <Link
            className="text-[var(--ui-link)] underline"
            href={`/platform/participants/${participantId}/authority/envelopes/${review.value.review.resourceId}/submit${review.after ? `?after=${encodeURIComponent(review.after)}` : ''}`}
          >
            Continue submission
          </Link>
          .
        </>
      ) : (
        'Saved envelope submission belongs to another workspace or cannot be read. It remains preserved.'
      )}
    </Box>
  );
}

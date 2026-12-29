'use client';

import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { z } from 'zod';
import { operationResponseSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import { type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';

const evidenceOperationView = z.strictObject({
  evidenceId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
  actorKey: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  receiptId: z.uuidv7(),
  recordDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  recordedAt: operationResponseSchema.shape.createdAt,
  historicalRevision: operationResponseSchema.shape.revision,
  operation: operationResponseSchema
    .pick({
      operationId: true,
      resourceRef: true,
      actionIntentId: true,
      state: true,
      truthState: true,
      revision: true,
      createdAt: true,
      updatedAt: true,
    })
    .extend({ resourceRef: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/) })
    .strict(),
});
const provenanceShape = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  actorKey: z.string(),
  provenance: z.object({
    evidenceId: z.string(),
    participantId: z.string(),
    privacyDomainId: z.string(),
    recordDigest: z.string(),
    sourceFormat: z.string(),
    status: z.enum([
      'VERIFIED_DEPLOYMENT_OBSERVATION',
      'VERIFIED_AUTHENTICATION_OCCURRENCE',
      'VERIFIED_BUSINESS_TRANSITION',
      'VERIFIED_TERMINAL_REJECTION',
      'VERIFIED_RPC_CUSTODY_PROJECTION',
      'VERIFIED_FACT_CUSTODY_PROJECTION',
      'SOURCE_RECONCILIATION_REQUIRED',
      'PROJECTION_RETIRED',
      'SOURCE_NOT_SUPPORTED',
    ]),
    custody: z.object({
      streamId: z.string(),
      sequence: z.string(),
      segmentId: z.uuid(),
      checkpoints: z.array(z.unknown()),
      checkpointState: z.enum(['RECORDED', 'NONE_RECORDED']),
      archiveAvailability: z.literal('NOT_RECHECKED'),
    }),
  }),
});
export function EvidenceProvenance({
  actor,
  actorKey,
  evidenceId,
  recordDigest,
}: {
  actor: SimulationActor;
  actorKey: string;
  evidenceId: string;
  recordDigest: string;
}) {
  const [open, setOpen] = useState(false),
    [operationOpen, setOperationOpen] = useState(false);
  const id = evidenceId.slice('urn:openpc:resource:'.length);
  const supported = z.uuidv7().safeParse(id).success;
  const provenance = useQuery({
    queryKey: [
      'evidence-provenance',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      actorKey,
      evidenceId,
      recordDigest,
    ],
    enabled: open && supported,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ provenanceRecordId: id });
      const response = await fetch(`/api/v1/ui/evidence-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Provenance unavailable');
      const value = provenanceShape.parse(await response.json());
      if (
        value.actorKey !== actorKey ||
        value.actor.participantId !== actor.participantId ||
        value.actor.privacyDomainId !== actor.privacyDomainId ||
        value.provenance.evidenceId !== evidenceId ||
        value.provenance.participantId !== `urn:openpc:participant:${actor.participantId}` ||
        value.provenance.privacyDomainId !== actor.privacyDomainId ||
        value.provenance.recordDigest !== recordDigest
      )
        throw Error('Provenance mismatch');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.provenance;
    },
  });
  const operation = useQuery({
    queryKey: [
      'evidence-linked-operation',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      actorKey,
      evidenceId,
      recordDigest,
    ],
    enabled:
      operationOpen &&
      !provenance.isError &&
      !provenance.isFetching &&
      provenance.data?.status === 'VERIFIED_BUSINESS_TRANSITION',
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ evidenceId, actorKey });
      const response = await fetch(`/api/v1/ui/evidence-operation-correlation?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Operation unavailable');
      const value = evidenceOperationView.parse(await response.json());
      if (
        value.actorKey !== actorKey ||
        value.evidenceId !== evidenceId ||
        value.recordDigest !== recordDigest
      )
        throw Error('Operation mismatch');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <h3 className="font-semibold">Evidence provenance</h3>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        A historical receipt does not grant authority. Current permission is checked for each read.
      </Text>
      {!supported ? (
        <Text className="mt-3 text-sm text-[var(--ui-muted)]">
          Provenance lookup requires an owner-supported evidence identifier.
        </Text>
      ) : (
        <Button
          className="secondary mt-4 cursor-pointer"
          type="button"
          disabled={provenance.isFetching}
          onClick={() => {
            setOpen(true);
            if (open) void provenance.refetch();
          }}
        >
          Read provenance
        </Button>
      )}
      {provenance.isFetching && (
        <DetailsSkeleton labels={['Status', 'Source', 'Archive checkpoint']} title="" />
      )}
      {provenance.isError && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-error)]">
          Provenance unavailable in the current context.
        </Text>
      )}
      {provenance.data && !provenance.isFetching && !provenance.isError && (
        <Box className="mt-4">
          <dl>
            <DetailRow label="Provenance status" help="The owner’s classification of this source.">
              <StatusBadge label={provenance.data.status} />
            </DetailRow>
            <DetailRow label="Source format" help="The recorded source format.">
              {provenance.data.sourceFormat}
            </DetailRow>
            <DetailRow
              label="Archive checkpoints"
              help="Recorded checkpoints are past admission, not current archive availability."
            >
              {provenance.data.custody.checkpoints.length} recorded
            </DetailRow>
          </dl>
          <Text className="mt-3 text-sm text-[var(--ui-muted)]">
            Archive availability and current object state have not been rechecked. Full provenance
            remains available in Workbench.
          </Text>
          {provenance.data.status === 'VERIFIED_BUSINESS_TRANSITION' && (
            <>
              <Button
                type="button"
                className="secondary mt-4 cursor-pointer"
                disabled={operation.isFetching}
                onClick={() => {
                  setOperationOpen(true);
                  if (operationOpen) void operation.refetch();
                }}
              >
                Read linked operation
              </Button>
              {operation.isFetching && (
                <DetailsSkeleton labels={['Operation', 'State', 'Effect']} title="" />
              )}
              {operation.isError && (
                <Text role="alert" className="mt-3 text-sm text-[var(--ui-error)]">
                  Linked operation unavailable in the current context.
                </Text>
              )}
              {operation.data && !operation.isFetching && !operation.isError && (
                <Box className="mt-4">
                  <h4 className="font-semibold">Current operation status</h4>
                  <dl>
                    <DetailRow
                      label="Operation"
                      help="The current owner operation linked to the verified receipt."
                    >
                      <CopyValue label="operation" value={operation.data.operation.operationId} />
                    </DetailRow>
                    <DetailRow label="State" help="The current operation state.">
                      <StatusBadge label={operation.data.operation.state} />
                    </DetailRow>
                    <DetailRow
                      label="Effect"
                      help="The current operation truth state; provider effects are not checked here."
                    >
                      {operation.data.operation.truthState}
                    </DetailRow>
                    <DetailRow
                      label="Historical revision"
                      help="The revision recorded by the historical receipt."
                    >
                      {operation.data.historicalRevision}
                    </DetailRow>
                  </dl>
                  <Text className="mt-3 text-sm text-[var(--ui-muted)]">
                    The historical receipt and current operation are separate observations. Current
                    object state and provider effects have not been checked.
                  </Text>
                </Box>
              )}
            </>
          )}
        </Box>
      )}
    </Box>
  );
}

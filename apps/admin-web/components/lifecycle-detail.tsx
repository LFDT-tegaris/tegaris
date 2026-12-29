'use client';
import { BackLink } from './back-link';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import {
  activation,
  approval,
  lifecycleKinds,
  loadLifecycleDetail,
  release,
  type LifecycleKind,
} from '../lib/lifecycle';
import { simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { LifecycleAction } from './lifecycle-action';
import { PageActionsMenu, PageActionItem } from './page-actions';

export function LifecycleDetail({ kind, id }: { kind: LifecycleKind; id: string }) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const definition = lifecycleKinds[kind];
  const query = useQuery({
    queryKey: ['lifecycle-detail', ...actorKey(session.data), kind, id],
    enabled: Boolean(actor),
    queryFn: ({ signal }) => {
      if (!actor) throw Error('Select a Participant workspace.');
      return loadLifecycleDetail(actor, kind, id, signal);
    },
    refetchOnWindowFocus: false,
  });
  const item = query.isError ? undefined : query.data?.record;
  const a = kind === 'approvals' ? approval.safeParse(item) : null;
  const r = kind === 'releases' ? release.safeParse(item) : null;
  const x = kind === 'activations' ? activation.safeParse(item) : null;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/lifecycle/${kind}`}>{definition.label}</BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            <ShieldCheck
              size={25}
              className="mr-2 inline align-[-3px] text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            {definition.singular} details
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Policy lifecycle owner record</Text>
        </Box>
        {x?.success && (
          <PageActionsMenu>
            <PageActionItem value="renew">
              <Link
                href={`/lifecycle/govern?${new URLSearchParams({ kind: 'policy-activation-renewal', targetRef: x.data.activationOccurrenceId, expectedRevision: x.data.revision })}`}
              >
                Review activation renewal
              </Link>
            </PageActionItem>
            <PageActionItem value="recover">
              <Link
                href={`/lifecycle/govern?${new URLSearchParams({ kind: 'policy-activation-recovery', targetRef: x.data.activationOccurrenceId, expectedRevision: x.data.revision })}`}
              >
                Review activation recovery
              </Link>
            </PageActionItem>
          </PageActionsMenu>
        )}
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={[`${definition.singular} ID`, 'State', 'Created', 'Updated']}
          status={`Loading ${definition.singular.toLowerCase()}…`}
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Record unavailable</h2>
          <p>The owner response could not be loaded or verified.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : item ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label={`${definition.singular} ID`}
              help="The exact identifier returned by the policy lifecycle owner."
            >
              <CopyValue
                value={`urn:openpc:resource:${id}`}
                label={`${definition.singular.toLowerCase()} ID`}
              />
            </DetailRow>
            <DetailRow
              label="State"
              help="The state returned by this record's owner. Approval, release and activation are separate stages."
            >
              <StatusBadge label={item.state} />
            </DetailRow>
            {item.createdAt && (
              <DetailRow label="Created" help="When the owner created this record.">
                {new Date(item.createdAt).toLocaleString()}
              </DetailRow>
            )}
            {item.updatedAt && (
              <DetailRow label="Updated" help="When the owner last updated this record.">
                {new Date(item.updatedAt).toLocaleString()}
              </DetailRow>
            )}
            {a?.success && (
              <>
                <DetailRow label="Maker" help="The subject that prepared this approval request.">
                  <CopyValue value={a.data.makerSubjectRef} label="maker reference" />
                </DetailRow>
                <DetailRow
                  label="Checker"
                  help="The independent checker selected for this approval when available."
                >
                  {a.data.checkerSubjectRef ? (
                    <CopyValue value={a.data.checkerSubjectRef} label="checker reference" />
                  ) : (
                    'Not specified'
                  )}
                </DetailRow>
              </>
            )}
            {x?.success && (
              <>
                <DetailRow
                  label="Release"
                  help="The release associated with this activation occurrence."
                >
                  <Link
                    className="font-semibold text-[var(--blue)]"
                    href={`/lifecycle/releases/${x.data.releaseBundleId.slice(-36)}`}
                  >
                    {x.data.releaseBundleId.slice(0, 27)}…{x.data.releaseBundleId.slice(-6)}
                  </Link>
                </DetailRow>
                {x.data.matchedTargetCount !== undefined &&
                  x.data.totalTargetCount !== undefined && (
                    <DetailRow
                      label="Target match"
                      help="Owner-reported target match counts for this activation occurrence."
                    >
                      {x.data.matchedTargetCount} / {x.data.totalTargetCount}
                    </DetailRow>
                  )}
              </>
            )}
          </dl>
          {r?.success && (
            <Box className="mt-8">
              <h2 className="mb-2 text-base font-semibold">Related stages</h2>
              <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                Only linked records returned and readable from the owner appear here.
              </Text>
              <dl className="m-0 max-w-[1000px]">
                <DetailRow
                  label="Approval"
                  help="The approval linked to this release, if returned and readable."
                >
                  {query.data?.lifecycle?.approval ? (
                    <Link
                      className="font-semibold text-[var(--blue)]"
                      href={`/lifecycle/approvals/${query.data.lifecycle.approval.approvalRequestId.slice(-36)}`}
                    >
                      {query.data.lifecycle.approval.state} · View approval
                    </Link>
                  ) : (
                    'Not available in this read'
                  )}
                </DetailRow>
                <DetailRow
                  label="Latest activation"
                  help="The latest activation linked to this release, if returned and readable."
                >
                  {query.data?.lifecycle?.occurrence ? (
                    <Link
                      className="font-semibold text-[var(--blue)]"
                      href={`/lifecycle/activations/${query.data.lifecycle.occurrence.activationOccurrenceId.slice(-36)}`}
                    >
                      {query.data.lifecycle.occurrence.state} · View activation
                    </Link>
                  ) : (
                    'Not available in this read'
                  )}
                </DetailRow>
              </dl>
            </Box>
          )}
          <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
            <summary>View technical details</summary>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Revision" help="The owner revision for this record.">
                {item.revision}
              </DetailRow>
              {a?.success && (
                <DetailRow
                  label="Candidate digest"
                  help="The exact candidate referenced by the approval."
                >
                  <CopyValue value={a.data.candidateDigest} label="candidate digest" />
                </DetailRow>
              )}
              {r?.success && (
                <>
                  <DetailRow label="Manifest digest" help="The release manifest digest.">
                    <CopyValue value={r.data.manifestDigest} label="manifest digest" />
                  </DetailRow>
                  <DetailRow
                    label="Dependency closure"
                    help="The release dependency closure digest."
                  >
                    <CopyValue
                      value={r.data.dependencyClosureDigest}
                      label="dependency closure digest"
                    />
                  </DetailRow>
                </>
              )}
              {x?.success && (
                <>
                  <DetailRow
                    label="Target generation"
                    help="The target generation digest for this occurrence."
                  >
                    <CopyValue
                      value={x.data.targetGenerationDigest}
                      label="target generation digest"
                    />
                  </DetailRow>
                  <DetailRow
                    label="Exact cohort"
                    help="The exact cohort digest for this occurrence."
                  >
                    <CopyValue value={x.data.exactCohortDigest} label="exact cohort digest" />
                  </DetailRow>
                </>
              )}
            </dl>
          </details>
          {actor ? (
            <LifecycleAction actor={actor} kind={kind} id={id} refresh={() => query.refetch()} />
          ) : null}
          <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
            This read describes the policy lifecycle record. It does not establish effective access
            or event delivery.
          </Text>
        </>
      ) : null}
    </Box>
  );
}

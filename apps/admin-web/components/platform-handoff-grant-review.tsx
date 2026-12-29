'use client';

import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { simulationActor } from '../lib/event-simulation';
import {
  assignmentGrant,
  grantProposal,
} from '../lib/workbench-shared/components/grant-workflow-contract';
import {
  handoffPreparation,
  declaredAssignment,
  validateDeclaredGrant,
} from '../lib/platform-handoff-assignment';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { useSession, actorKey } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { GrantApprovalDecision } from './grant-approval-decision';
import { PlatformHandoffAssignmentSummary } from './platform-handoff-assignment-summary';
import { BackLink } from './back-link';

const uuid = z.uuidv7();
const hash = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const selection = z.object({ approvalId: uuid, preparationId: uuid, principalId: uuid });
const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: hash,
  revision: z.string(),
  state: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  stepUp: z.object({
    actionIntentId: z.string(),
    actionIntentDigest: hash,
    resourceId: z.string(),
    resourceDigest: hash,
  }),
  proposal: grantProposal,
});
export function PlatformHandoffGrantReview(props: z.infer<typeof selection>) {
  const session = useSession(),
    parsed = selection.safeParse(props);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Approval']} status="Loading workspace…" />;
  if (!parsed.success || !session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform approval unavailable</h2>
        <p>Open an exact successor assignment approval in a Platform session.</p>
      </Box>
    );
  return (
    <Scoped
      key={[...actorKey(session.data), ...Object.values(parsed.data)].join(':')}
      actor={actorKey(session.data)}
      selected={parsed.data}
    />
  );
}
function Scoped({
  actor,
  selected,
}: {
  actor: (string | null | undefined)[];
  selected: z.infer<typeof selection>;
}) {
  const query = useQuery({
    queryKey: [
      'platform-handoff-grant-review',
      ...actor,
      selected.approvalId,
      selected.preparationId,
      selected.principalId,
    ],
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const [grantResponse, preparationResponse] = await Promise.all([
        fetch(
          `/api/v1/ui/grant-workbench?${new URLSearchParams({ mode: 'platform-handoff', detailApprovalId: selected.approvalId })}`,
          { cache: 'no-store', signal },
        ),
        fetch(
          `/api/v1/ui/platform-ceiling-workbench?${new URLSearchParams({ approvalRequestId: selected.preparationId })}`,
          { cache: 'no-store', signal },
        ),
      ]);
      const grant = z
        .object({ actor: simulationActor.extend({ role: z.literal('viewer') }), approval })
        .parse(grantResponse.ok ? await grantResponse.json() : undefined);
      const preparation = handoffPreparation.parse(
        preparationResponse.ok ? await preparationResponse.json() : undefined,
      );
      await verifyPlatformSession(actor, signal);
      const p = grant.approval.proposal;
      const declaration = await declaredAssignment(
        preparation,
        grant.actor,
        selected.preparationId,
        selected.principalId,
      );
      const checked = await validateDeclaredGrant(p.proposedGrant, grant.actor, declaration);
      if (
        grant.actor.sessionId !== actor[0] ||
        grant.actor.principalId !== actor[2] ||
        grant.actor.participantId !== actor[3] ||
        grant.actor.contextEpoch !== actor[5] ||
        (actor[4] && grant.actor.privacyDomainId !== actor[4]) ||
        grant.approval.checkerSubjectRef !== declaration.checker ||
        grant.approval.checkerSubjectRef !== `urn:openpc:resource:${grant.actor.principalId}` ||
        grant.approval.approvalRequestId !== `urn:openpc:resource:${selected.approvalId}` ||
        p.kind !== 'assignment' ||
        p.mutation !== 'CREATE' ||
        p.expectedRevision !== '0' ||
        p.resourceId !== declaration.admin.assignmentId ||
        p.candidateDigest !== grant.approval.candidateDigest ||
        p.candidateDigest !== checked.candidateDigest
      )
        throw Error('Assignment does not match the consumed preparation');
      return grant;
    },
  });
  if (query.isLoading)
    return (
      <DetailsSkeleton
        labels={['Approval', 'Administrator', 'Assignment']}
        status="Loading successor assignment…"
      />
    );
  if (query.isError || !query.data)
    return (
      <Box className="state">
        <h2>Successor assignment unavailable</h2>
        <p>The exact preparation or approval could not be verified for this Platform session.</p>
        <Button onClick={() => void query.refetch()}>Try again</Button>
      </Box>
    );
  const item = query.data.approval,
    grant = assignmentGrant.parse(item.proposal.proposedGrant);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/platform/handoff">Platform authority handoff</BackLink>
      <h1>Successor assignment approval</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the exact assignment from the consumed Platform preparation. Approval and effective
        access are separate.
      </Text>
      <PlatformHandoffAssignmentSummary grant={grant} />
      <dl>
        <DetailRow label="Candidate digest" help="The owner candidate reviewed for approval.">
          <CopyValue label="candidate digest" value={item.candidateDigest} />
        </DetailRow>
      </dl>
      <GrantApprovalDecision
        actor={query.data.actor}
        selected={item}
        refresh={query.refetch}
        platformSession={actor}
      />
    </Box>
  );
}

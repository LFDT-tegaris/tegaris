'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { simulationActor } from '../lib/event-simulation';
import { readEvidenceReview, type EvidenceReviewSnapshot } from '../lib/evidence-review';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { EvidenceTabs } from './evidence-tabs';
import { FloatingInput } from './floating-field';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { EvidenceDecision } from './evidence-decision';
import { ProtectedProofSummary } from './protected-proof-summary';
import { FactRetirementSummary } from './fact-retirement-summary';
import { EvidenceSelection } from './evidence-selection';
export function EvidenceReviewLookup() {
  const router = useRouter(),
    [id, setId] = useState(''),
    [error, setError] = useState('');
  return (
    <Box className="max-w-[1100px]">
      <h1>Evidence approvals</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Find an exact evidence, hold, retention or deletion approval.
      </Text>
      <EvidenceTabs selected="reviews" />
      <form
        className="mt-5 max-w-[650px]"
        onSubmit={(event) => {
          event.preventDefault();
          const value = id.trim().replace(/^urn:openpc:resource:/u, '');
          if (!z.uuidv7().safeParse(value).success) {
            setError('Enter the exact approval UUID or resource reference.');
            return;
          }
          setError('');
          router.push(`/evidence/reviews/${value}`);
        }}
      >
        <FloatingInput
          label="Approval ID"
          required
          value={id}
          onChange={(event) => {
            setId(event.target.value);
            setError('');
          }}
        />
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary cursor-pointer">
            Find approval
          </Button>
        </Flex>
      </form>
    </Box>
  );
}
const titles: Record<string, string> = {
  'retention-policy': 'Activate retention policy',
  'retention-policy-retire': 'Retire retention policy',
  'evidence-participant-hold': 'Create Participant-wide hold',
  'evidence-participant-hold-release': 'Release Participant-wide hold',
  'evidence-hold': 'Create evidence hold',
  'evidence-hold-release': 'Release evidence hold',
  'evidence-export': 'Export evidence',
  'protected-proof-retention': 'Retain protected Identity proof',
  'protected-proof-access': 'Request protected proof access',
  'evidence-deletion': 'Delete local evidence',
  'evidence-deletion-batch': 'Delete local evidence batch',
  'evidence-deletion-continuation': 'Continue local evidence deletion',
  'evidence-deletion-runtime': 'Retire runtime artifact',
  'evidence-deletion-fact': 'Retire Fact payload',
  'evidence-deletion-candidate': 'Retire candidate payload',
  'evidence-deletion-search': 'Delete search projection',
  'evidence-deletion-normalized': 'Delete normalized projection',
  'evidence-deletion-projection-continuation': 'Continue projection deletion',
  'evidence-deletion-raw': 'Delete raw proof',
  'evidence-deletion-raw-continuation': 'Continue raw proof deletion',
};
export function EvidenceReviewDetail({ id }: { id: string }) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Evidence approval']} status="Loading workspace…" />
    );
  if (
    session.isError ||
    !parsed.success ||
    !session.data?.authenticated ||
    session.data.contextMode !== 'PARTICIPANT'
  )
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to inspect evidence approvals.</p>
      </Box>
    );
  return <Scoped key={`${actorKey(session.data).join(':')}:${id}`} actor={parsed.data} id={id} />;
}
function Scoped({ actor, id }: { actor: z.infer<typeof simulationActor>; id: string }) {
  const client = useQueryClient(),
    [visible, setVisible] = useState(true),
    [ceremony, setCeremony] = useState<EvidenceReviewSnapshot>();
  const visibleRef = useRef(true);
  useEffect(() => {
    const hide = () => {
        visibleRef.current = false;
        setVisible(false);
        void client.cancelQueries({ queryKey: ['evidence-review'] });
        client.removeQueries({ queryKey: ['evidence-review'] });
      },
      focus = () => {
        visibleRef.current = true;
        setVisible(true);
      },
      visibility = () => {
        if (document.visibilityState !== 'visible') hide();
      };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
      void client.cancelQueries({ queryKey: ['evidence-review'] });
      client.removeQueries({ queryKey: ['evidence-review'] });
    };
  }, [client]);
  const query = useQuery({
    queryKey: ['evidence-review', ...Object.values(actor), id],
    enabled: visible,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => readEvidenceReview(actor, id, signal),
  });
  const value = visible && !query.isError ? query.data : undefined;
  const decisionValue = ceremony ?? value;
  const supportedDecision =
    decisionValue &&
    [
      'evidence-export',
      'protected-proof-retention',
      'protected-proof-access',
      'retention-policy',
      'retention-policy-retire',
      'evidence-hold',
      'evidence-hold-release',
      'evidence-participant-hold',
      'evidence-participant-hold-release',
      'evidence-deletion',
      'evidence-deletion-batch',
      'evidence-deletion-continuation',
      'evidence-deletion-raw',
      'evidence-deletion-raw-continuation',
      'evidence-deletion-search',
      'evidence-deletion-normalized',
      'evidence-deletion-projection-continuation',
      'evidence-deletion-runtime',
      'evidence-deletion-fact',
      'evidence-deletion-candidate',
    ].includes(decisionValue.kind);
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/evidence/reviews">Evidence approvals</BackLink>
      <h1>Evidence approval</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        An approval, its original operation, and any physical deletion or export outcome are
        separate owner records.
      </Text>
      {!visible ? (
        <Text className="mt-6 text-sm text-[var(--ui-muted)]">
          Evidence is hidden while this window is inactive.
        </Text>
      ) : query.isLoading ? (
        <DetailsSkeleton
          labels={['Approval', 'Candidate', 'Operation']}
          status="Loading evidence approval…"
        />
      ) : query.isError ? (
        <Box className="state mt-6">
          <h2>Evidence approval unavailable</h2>
          <p>The owner could not provide this exact request in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        value && (
          <>
            <dl className="mt-6 max-w-[1000px]">
              <DetailRow label="Action" help="The exact owner operation.">
                {titles[value.kind]}
              </DetailRow>
              <DetailRow label="Approval" help="The independent approval state.">
                <StatusBadge label={value.approval.state} />
              </DetailRow>
              <DetailRow label="Candidate" help="The separately recorded owner candidate state.">
                <StatusBadge label={value.candidate.state} />
              </DetailRow>
              <DetailRow
                label="Operation"
                help="The original committed operation, when returned by its owner."
              >
                {value.operation ? (
                  <StatusBadge label={value.operation.state} />
                ) : value.operationUnavailable ? (
                  'Owner read unavailable'
                ) : (
                  'Not returned in this read'
                )}
              </DetailRow>
              <DetailRow label="Maker" help="The principal that prepared the request.">
                <CopyValue value={value.approval.makerSubjectRef} label="maker" />
              </DetailRow>
              <DetailRow label="Checker" help="The independent checker.">
                {value.approval.checkerSubjectRef ? (
                  <CopyValue value={value.approval.checkerSubjectRef} label="checker" />
                ) : (
                  'Not specified'
                )}
              </DetailRow>
              <DetailRow label="Expires" help="The owner-recorded candidate expiry.">
                {new Date(value.candidate.expiresAt).toLocaleString()}
              </DetailRow>
              <DetailRow label="Candidate digest" help="The exact owner candidate digest.">
                <CopyValue value={value.candidate.candidateDigest} label="candidate digest" />
              </DetailRow>
            </dl>
            {value.kind.startsWith('protected-proof-') && (
              <ProtectedProofSummary kind={value.kind} candidate={value.candidate.candidate} />
            )}
            {value.factRetirement && <FactRetirementSummary value={value.factRetirement} />}
            {value.evidenceSelection && (
              <details className="mt-5 text-sm">
                <summary className="cursor-pointer text-[var(--ui-link)]">
                  Review exact selected records ({value.evidenceSelection.records.length})
                </summary>
                <Text className="mt-3 text-sm text-[var(--ui-muted)]">
                  The owner binds this selection to the reviewed request digest.
                </Text>
                <div className="mt-4">
                  <EvidenceSelection selection={value.evidenceSelection} />
                </div>
              </details>
            )}
            <details
              className="mt-5 text-sm"
              open={
                (value.kind.startsWith('evidence-deletion') && !value.factRetirement) || undefined
              }
            >
              <summary className="cursor-pointer text-[var(--ui-link)]">
                View reviewed request
              </summary>
              <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                {JSON.stringify(value.candidate.candidate, null, 2)}
              </pre>
            </details>
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              {supportedDecision
                ? value.kind.startsWith('protected-proof-')
                  ? 'Approval covers the exact protected source or object. Access and one-time delivery remain separate.'
                  : value.kind === 'evidence-export'
                    ? 'Approval authorizes the exact export request; the resulting artifact and its availability remain separate.'
                    : value.kind.startsWith('evidence-deletion')
                      ? value.factRetirement
                        ? 'Review the exact payload and archived source above. Approval does not establish physical retirement; inspect the original operation and its receipt separately.'
                        : 'Review the exact selection and before digest above. Approval does not establish physical deletion; inspect the original operation and its receipt separately.'
                      : 'A recorded hold does not grant evidence access.'
                : 'Decisions for this evidence action are not yet available in this workspace. A deletion request does not prove physical deletion.'}
            </Text>
          </>
        )
      )}
      {supportedDecision && decisionValue && (
        <div hidden={!visible}>
          <EvidenceDecision
            actor={actor}
            value={decisionValue}
            refresh={() => (visibleRef.current ? query.refetch() : Promise.resolve())}
            onBusyChange={(busy) => setCeremony(busy ? decisionValue : undefined)}
          />
        </div>
      )}
    </Box>
  );
}

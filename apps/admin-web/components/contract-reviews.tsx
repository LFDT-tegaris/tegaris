'use client';
import { BackLink } from './back-link';
import { Accordion, Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { contractRequestPage } from '../lib/workbench-shared/lib/contract-catalogue';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { readContractSnapshot, contractRegistrationOperation } from '../lib/contract-transaction';
import { actorKey, useSession } from './session';
import { ContractTabs } from './contract-inventory';
import { CursorPagination, DataTable } from './data-table';
import { ToolbarChakraFilter } from './chakra-select';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { ContractDecision } from './contract-decision';
import { AbiCandidateSummary } from './contract-abi-summary';
import { MethodPtvSummary } from './contract-method-summary';
import { CandidateRoleList } from './candidate-role-list';
import { CandidateBinding } from './candidate-binding';
import { PrincipalReference } from './principal-reference';
import {
  ContractMethodTechnicalDetails,
  contractMethodTechnicalFields,
} from './contract-method-technical-details';
const candidateLabels: Record<string, string> = {
  reason: 'Reason',
  resourceId: 'Planned resource ID',
  logicalName: 'Internal name',
  displayName: 'Display name',
  logicalContractId: 'Logical contract',
  chainId: 'Chain ID',
  networkId: 'Network',
  contractAddress: 'Contract address',
  codeDigest: 'Code digest',
  genesisDigest: 'Genesis digest',
  abiArtifactId: 'ABI',
  abiDigest: 'ABI digest',
  abiVersion: 'ABI version',
  runtimeBindingId: 'Deployment',
  canonicalSignature: 'Method signature',
  selector: 'Selector',
  effect: 'Effect',
  approvalRequirement: 'Approval requirement',
  mfaRequirement: 'Authentication requirement',
  proxyAddress: 'Proxy address',
  implementationAddress: 'Implementation address',
  implementationCodeDigest: 'Implementation code digest',
};

export function ContractReviews({ id }: { id?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Approval', 'Candidate']} status="Loading workspace…" />;
  if (!actor.success) return <Box className="state">Workspace context is unavailable.</Box>;
  return (
    <Scoped key={`${actorKey(session.data).join(':')}:${id ?? ''}`} actor={actor.data} id={id} />
  );
}
function Scoped({ actor, id }: { actor: SimulationActor; id?: string }) {
  const [category, setCategory] = useState('methods'),
    [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'contract-reviews',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
      category,
      cursor,
    ],
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (id) {
        const v = await readContractSnapshot(actor, id, signal);
        return { kind: 'detail' as const, value: v };
      }
      const p = new URLSearchParams({ category, requests: 'true', ...(cursor ? { cursor } : {}) });
      const r = await fetch(`/api/v1/ui/contract-catalogue?${p}`, { cache: 'no-store', signal });
      const v = contractRequestPage.parse(r.ok ? await r.json() : undefined);
      if (!sameSimulationActor(actor, v.actor)) throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return { kind: 'list' as const, value: v };
    },
  });
  const data = query.isError ? undefined : query.data,
    list = data?.kind === 'list' ? data.value : undefined,
    detail = data?.kind === 'detail' ? data.value : undefined;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/contracts/reviews">Contract requests</BackLink>}
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>{id ? 'Contract request' : 'Contract requests'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Independent approval and candidate owner records.
          </Text>
        </Box>
      </Flex>
      {!id && <ContractTabs selected="reviews" />}
      {query.isError ? (
        <Box className="state">
          <h2>Requests unavailable</h2>
          <p>The owner could not provide this information in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['Approval', 'Candidate', 'Expires']}
            status="Loading request…"
          />
        ) : (
          detail && (
            <>
              <dl className="max-w-[1000px]">
                <DetailRow label="Request type" help="The proposed contract operation.">
                  {contractRegistrationOperation(detail.kind).label}
                </DetailRow>
                <DetailRow label="Approval" help="The independent approval state.">
                  <StatusBadge label={detail.approval.state} />
                </DetailRow>
                <DetailRow label="Candidate" help="The candidate owner’s separate state.">
                  <StatusBadge label={detail.candidate.state} />
                </DetailRow>
                <DetailRow
                  label="Operation"
                  help="The committed operation state when returned by its owner."
                >
                  {detail.operation ? (
                    <StatusBadge label={detail.operation.state} />
                  ) : (
                    'Not returned'
                  )}
                </DetailRow>
                <DetailRow
                  label="Expires"
                  help="The candidate expiry; the device clock is not an authority decision."
                >
                  {new Date(detail.candidate.expiresAt).toLocaleString()}
                  {Date.parse(detail.candidate.expiresAt) < Date.now() && (
                    <span className="ml-2 text-xs text-[var(--ui-warning)]">
                      Past on device clock
                    </span>
                  )}
                </DetailRow>
                <DetailRow label="Maker" help="The requester.">
                  <PrincipalReference
                    actor={actor}
                    reference={detail.approval.makerSubjectRef}
                    label="maker"
                  />
                </DetailRow>
                <DetailRow label="Checker" help="The assigned independent checker.">
                  {detail.approval.checkerSubjectRef ? (
                    <PrincipalReference
                      actor={actor}
                      reference={detail.approval.checkerSubjectRef}
                      label="checker"
                    />
                  ) : (
                    'Eligible independent checker'
                  )}
                </DetailRow>
                {detail.kind !== 'contract-method' && (
                  <>
                    <DetailRow label="Resource" help="The candidate resource.">
                      <CopyValue value={detail.candidate.resourceRef} label="resource" />
                    </DetailRow>
                    <DetailRow label="Candidate digest" help="The immutable candidate identifier.">
                      <CopyValue
                        value={detail.candidate.candidateDigest}
                        label="candidate digest"
                      />
                    </DetailRow>
                  </>
                )}
                {Object.entries(candidateLabels).map(([field, label]) => {
                  const value = detail.candidate.candidate[field];
                  if (
                    (detail.kind === 'contract-method' &&
                      contractMethodTechnicalFields.has(field)) ||
                    typeof value !== 'string' ||
                    !value
                  )
                    return null;
                  return (
                    <DetailRow
                      key={field}
                      label={label}
                      help={
                        field === 'runtimeBindingId'
                          ? 'The reference is in the candidate; the name comes from current owner data.'
                          : 'Included in the verified candidate.'
                      }
                    >
                      {field === 'runtimeBindingId' && detail.kind === 'contract-method' ? (
                        <CandidateBinding actor={actor} bindingId={value} label={label} />
                      ) : field.endsWith('Id') ||
                        field.endsWith('Digest') ||
                        field.endsWith('Address') ? (
                        <CopyValue value={value} label={label} />
                      ) : (
                        value
                      )}
                    </DetailRow>
                  );
                })}
                {(['requiredRoles', 'environments'] as const).map((field) => {
                  const value = detail.candidate.candidate[field];
                  if (!Array.isArray(value) || !value.every((entry) => typeof entry === 'string'))
                    return null;
                  return (
                    <DetailRow
                      key={field}
                      label={field === 'requiredRoles' ? 'Required roles' : 'Environments'}
                      help={
                        field === 'requiredRoles'
                          ? 'Role references are in the candidate; names come from current owner data.'
                          : 'Included in the verified candidate.'
                      }
                    >
                      {field === 'requiredRoles' && value.length ? (
                        <CandidateRoleList actor={actor} roles={value} />
                      ) : value.length ? (
                        value.join(', ')
                      ) : (
                        'None'
                      )}
                    </DetailRow>
                  );
                })}
                {detail.kind === 'contract-abi' && (
                  <AbiCandidateSummary candidate={detail.candidate.candidate} />
                )}
                {detail.kind === 'contract-method' && (
                  <MethodPtvSummary candidate={detail.candidate.candidate} />
                )}
              </dl>
              <>
                <Accordion.Root collapsible className="mt-5 max-w-[1000px]">
                  <Accordion.Item value="complete-candidate">
                    <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-3 text-left text-sm text-[var(--ui-link)]">
                      View complete request <Accordion.ItemIndicator />
                    </Accordion.ItemTrigger>
                    <Accordion.ItemContent>
                      <Accordion.ItemBody>
                        {detail.kind === 'contract-method' && (
                          <ContractMethodTechnicalDetails
                            candidate={detail.candidate.candidate}
                            candidateDigest={detail.candidate.candidateDigest}
                            resourceRef={detail.candidate.resourceRef}
                          />
                        )}
                        <pre className="max-h-[28rem] overflow-auto rounded-md bg-[var(--ui-subtle)] p-4 text-xs leading-5 text-[var(--ui-text)]">
                          {JSON.stringify(detail.candidate.candidate, null, 2)}
                        </pre>
                      </Accordion.ItemBody>
                    </Accordion.ItemContent>
                  </Accordion.Item>
                </Accordion.Root>
                {detail.kind !== 'contract-method' && (
                  <Text
                    role="status"
                    className="mt-5 max-w-[1000px] rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]"
                  >
                    Historical Participant registration request. Contract registration and ABI
                    management are now handled by the Platform. This request is available for
                    reference; new approval is unavailable here.
                  </Text>
                )}
                <ContractDecision
                  actor={actor}
                  value={detail}
                  refresh={query.refetch}
                  allowNewDecision={detail.kind === 'contract-method'}
                />
              </>
            </>
          )
        )
      ) : (
        <>
          <Flex className="toolbar flex-wrap">
            <ToolbarChakraFilter
              label="Filter requests by type"
              value={category}
              defaultValue="methods"
              buttonLabel={
                category === 'methods'
                  ? 'Method permissions'
                  : category === 'assets'
                    ? 'Historical logical contracts'
                    : category === 'abis'
                      ? 'Historical ABI imports'
                      : 'Historical deployments'
              }
              showActiveCount={false}
              options={[
                { value: 'methods', label: 'Method permissions' },
                { value: 'assets', label: 'Historical logical contracts' },
                { value: 'abis', label: 'Historical ABI imports' },
                { value: 'bindings', label: 'Historical deployments' },
              ]}
              onChange={(value) => {
                setCategory(value);
                setCursor(null);
                setHistory([]);
              }}
            />
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={!!list?.nextCursor}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(list?.nextCursor ?? null);
              }}
            />
          </Flex>
          {category !== 'methods' && (
            <Text className="mb-4 text-sm text-[var(--ui-muted)]">
              Historical Participant registration requests are retained for reference. New contract
              and ABI registration is managed by the Platform.
            </Text>
          )}
          <DataTable className="min-w-[650px] table-fixed" busy={query.isLoading}>
            <thead>
              <tr>
                <th>Request</th>
                <th>Approval</th>
                <th>Requested by</th>
                <th>Updated</th>
              </tr>
            </thead>
            {query.isLoading ? (
              <TableSkeleton columns={4} />
            ) : (
              <tbody>
                {list?.items.map((item) => (
                  <tr key={item.approvalRequestId}>
                    <td>
                      <Link
                        className="text-[var(--ui-link)]"
                        href={`/contracts/reviews/${item.approvalRequestId.slice(-36)}`}
                      >
                        Request · {item.approvalRequestId.slice(-8)}
                      </Link>
                    </td>
                    <td>
                      <StatusBadge label={item.state} />
                    </td>
                    <td>
                      <CopyValue value={item.makerSubjectRef} label="maker" />
                    </td>
                    <td>{new Date(item.updatedAt).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {list?.items.length === 0 && (
            <Box className="state">
              <Inbox size={26} />
              <h2>No requests found</h2>
              <p>No readable requests were returned for this category.</p>
            </Box>
          )}
        </>
      )}
    </Box>
  );
}

'use client';
import Link from 'next/link';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { ciglAnalysisResponseSchema } from '../../../services/control-api/src/configuration/cigl/analysis-contract';
import { ciglGrantResponseSchema } from '../../../services/control-api/src/configuration/cigl/grant-contract';
import { ciglSettingsResponseSchema } from '../../../services/control-api/src/configuration/cigl/settings-contract';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import {
  interactionSurfaces,
  interactionSubjectLabels,
  type InteractionRecordKind,
} from '../lib/interaction';
import { verifySessionActor } from '../lib/verify-session-actor';
import { loadRoleSummary } from '../lib/roles';
import { RoleLink } from './role-link';
import { CandidateBinding } from './candidate-binding';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';
import { InteractionSettingsOverview } from './interaction-settings-overview';
import {
  loadInteractionGrantMethod,
  loadInteractionAnalysisMethod,
} from '../lib/interaction-context';

const response = z.discriminatedUnion('kind', [
  z.object({
    actor: simulationActor,
    kind: z.literal('cigl-analysis'),
    result: ciglAnalysisResponseSchema,
  }),
  z.object({
    actor: simulationActor,
    kind: z.literal('cigl-grant'),
    result: ciglGrantResponseSchema,
  }),
  z.object({
    actor: simulationActor,
    kind: z.literal('cigl-settings'),
    result: ciglSettingsResponseSchema,
  }),
]);
const titles = {
  analysis: 'Interaction analysis',
  grant: 'Method grant',
  settings: 'Interaction settings',
} as const;
export function InteractionRecord({ kind, id }: { kind: InteractionRecordKind; id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['interaction-record', ...actorKey(session.data), kind, id],
    enabled: actor.success,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Workspace unavailable');
      const result = await fetch(
        `/api/v1/ui/transaction-workbench?${new URLSearchParams({ kind: `cigl-${kind}`, resourceId: id })}`,
        { cache: 'no-store', signal },
      );
      const value = response.parse(result.ok ? await result.json() : undefined);
      const ownerId =
        value.kind === 'cigl-analysis'
          ? value.result.analysisId
          : value.kind === 'cigl-grant'
            ? value.result.grantId
            : value.result.ciglSettingsId;
      if (
        value.kind !== `cigl-${kind}` ||
        ownerId !== `urn:openpc:resource:${id}` ||
        !sameSimulationActor(value.actor, actor.data)
      )
        throw Error('Owner record scope changed');
      await verifySessionActor(actor.data, 'PARTICIPANT', signal);
      return value;
    },
  });
  const grant = query.data?.kind === 'cigl-grant' ? query.data.result : undefined;
  const analysis = query.data?.kind === 'cigl-analysis' ? query.data.result : undefined;
  const bindingId = grant?.definition.runtimeBindingId ?? analysis?.definition.runtimeBindingId;
  const roleId =
    grant?.definition.subject.kind === 'ROLE' ? grant.definition.subject.id : undefined;
  const method = useQuery({
    queryKey: [
      'interaction-grant-method',
      ...actorKey(session.data),
      bindingId,
      grant?.definition.selector,
    ],
    enabled: actor.success && !!bindingId && !!grant,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!actor.success || !bindingId || !grant) throw Error('Workspace unavailable');
      return loadInteractionGrantMethod(actor.data, bindingId, grant.definition.selector, signal);
    },
  });
  const analysisMethod = useQuery({
    queryKey: [
      'interaction-analysis-method',
      ...actorKey(session.data),
      analysis?.definition.contractMethodPolicyId,
      bindingId,
    ],
    enabled: actor.success && !!analysis && !!bindingId,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!actor.success || !analysis || !bindingId) throw Error('Workspace unavailable');
      return loadInteractionAnalysisMethod(
        actor.data,
        bindingId,
        analysis.definition.contractMethodPolicyId,
        signal,
      );
    },
  });
  const role = useQuery({
    queryKey: ['role-summary-detail', ...actorKey(session.data), roleId?.slice(-36)],
    enabled: actor.success && !!roleId,
    staleTime: 60_000,
    queryFn: ({ signal }) => {
      if (!actor.success || !roleId) throw Error('Workspace unavailable');
      return loadRoleSummary(actor.data, roleId.slice(-36), signal);
    },
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this record.</p>
      </Box>
    );
  const item = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/interactions?view=records">Interaction records</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{titles[kind]}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Recorded interaction details</Text>
        </div>
      </Flex>
      {item?.kind === 'cigl-grant' && item.result.origin === 'SHARED' && (
        <Button asChild mb="5" className="primary cursor-pointer">
          <Link href={`/interactions/manage?grant=${id}&revision=${item.result.revision}`}>
            Change grant status
          </Link>
        </Button>
      )}
      {item?.kind === 'cigl-analysis' &&
        item.result.state === 'OPEN' &&
        item.result.revision === '1' && (
          <Button asChild mb="5" className="primary cursor-pointer">
            <Link href={`/interactions/manage?analysis=${id}&revision=${item.result.revision}`}>
              Record observation
            </Link>
          </Button>
        )}
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['State', 'Revision', 'Runtime permission']}
          status="Loading interaction record…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Interaction record unavailable</h2>
          <p>The owner could not provide this exact record for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        item && (
          <>
            <h2 className="mb-3 text-base font-semibold">Overview</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="State" help="The state recorded by the resource owner.">
                <StatusBadge
                  label={item.kind === 'cigl-grant' ? item.result.status : item.result.state}
                />
              </DetailRow>
              <DetailRow label="Revision" help="The owner's current revision.">
                {item.result.revision}
              </DetailRow>
              {item.kind === 'cigl-analysis' && (
                <>
                  <DetailRow
                    label="Contract deployment"
                    help="The deployment bound to this analysis."
                  >
                    <CandidateBinding
                      actor={actor.data}
                      bindingId={item.result.definition.runtimeBindingId}
                      label="contract deployment reference"
                    />
                  </DetailRow>
                  <DetailRow label="Method" help="The method policy bound to this analysis.">
                    {analysisMethod.data ?? (
                      <CopyValue
                        value={item.result.definition.contractMethodPolicyId}
                        label="method policy"
                      />
                    )}
                  </DetailRow>
                  <DetailRow label="Analysis type" help="The input bound to the analysis.">
                    {'transactionHash' in item.result.definition
                      ? 'Signed transaction'
                      : 'ETH_CALL'}
                  </DetailRow>
                  <DetailRow
                    label={
                      'transactionHash' in item.result.definition ? 'Transaction' : 'Call intent'
                    }
                    help="The transaction hash or call intent digest bound to this analysis."
                  >
                    <CopyValue
                      value={
                        'transactionHash' in item.result.definition
                          ? item.result.definition.transactionHash
                          : item.result.definition.callIntentDigest
                      }
                      label="analysis input"
                    />
                  </DetailRow>
                  <DetailRow
                    label="Observation"
                    help="An observation is evidence; it does not grant permission."
                  >
                    {item.result.observation ? 'Recorded' : 'Not recorded'}
                  </DetailRow>
                  <DetailRow
                    label="Profile compilation"
                    help="Review queues compilation; it does not install a profile."
                  >
                    {item.result.review?.profileCompilation ?? 'Not requested'}
                  </DetailRow>
                  <DetailRow label="Expires" help="The expiry recorded by the owner.">
                    {new Date(item.result.expiresAt).toLocaleString()}
                    {Date.parse(item.result.expiresAt) < Date.now() && (
                      <span className="ml-2 text-xs text-[var(--ui-warning)]">
                        Past validity (device clock)
                      </span>
                    )}
                  </DetailRow>
                </>
              )}
              {item.kind === 'cigl-grant' && (
                <>
                  <DetailRow label="Contract deployment" help="The deployment named in this grant.">
                    <CandidateBinding
                      actor={actor.data}
                      bindingId={item.result.definition.runtimeBindingId}
                      label="contract deployment reference"
                    />
                  </DetailRow>
                  <DetailRow
                    label="Method"
                    help="The method associated with this selector, when available."
                  >
                    {method.data ?? (
                      <CopyValue value={item.result.definition.selector} label="method selector" />
                    )}
                  </DetailRow>
                  <DetailRow label="Effect" help="The grant's configured effect.">
                    {item.result.definition.effect === 'ALLOW' ? 'Allow' : 'Deny'}
                  </DetailRow>
                  <DetailRow label="Surface" help="The interaction surface named in the grant.">
                    <span title={item.result.definition.surface}>
                      {interactionSurfaces.find(
                        (option) => option.value === item.result.definition.surface,
                      )?.label ?? item.result.definition.surface}
                    </span>
                  </DetailRow>
                  <DetailRow label="Subject" help="The grant's subject kind.">
                    <span className="inline-flex flex-wrap items-center gap-2">
                      {interactionSubjectLabels[item.result.definition.subject.kind]}
                      {item.result.definition.subject.kind === 'ROLE' ? (
                        <RoleLink
                          roleId={item.result.definition.subject.id}
                          label={role.data?.displayName}
                        />
                      ) : 'id' in item.result.definition.subject ? (
                        <CopyValue
                          value={item.result.definition.subject.id}
                          label="subject reference"
                        />
                      ) : null}
                    </span>
                  </DetailRow>
                  <DetailRow label="Method selector" help="The selector named by the grant.">
                    <CopyValue value={item.result.definition.selector} label="method selector" />
                  </DetailRow>
                </>
              )}
              {item.kind === 'cigl-settings' && (
                <InteractionSettingsOverview definition={item.result.definition} />
              )}
            </dl>
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              This record alone does not establish effective runtime permission or installation.
            </Text>
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Resource ID" help="The exact owner resource reference.">
                  <CopyValue value={`urn:openpc:resource:${id}`} label="resource ID" />
                </DetailRow>
                {(item.kind === 'cigl-analysis' || item.kind === 'cigl-grant') && (
                  <DetailRow
                    label="Contract deployment"
                    help="The runtime binding associated with this record."
                  >
                    <CopyValue
                      value={item.result.definition.runtimeBindingId}
                      label="contract deployment reference"
                    />
                  </DetailRow>
                )}
                <DetailRow label="Digest" help="The digest recorded by the owner.">
                  <CopyValue
                    value={
                      item.kind === 'cigl-analysis'
                        ? item.result.capsuleDigest
                        : item.kind === 'cigl-grant'
                          ? item.result.grantDigest
                          : item.result.definitionDigest
                    }
                    label="record digest"
                  />
                </DetailRow>
              </dl>
              {item.kind === 'cigl-settings' && (
                <Box
                  as="pre"
                  className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs"
                >
                  {JSON.stringify(item.result.definition, null, 2)}
                </Box>
              )}
            </details>
          </>
        )
      )}
    </Box>
  );
}

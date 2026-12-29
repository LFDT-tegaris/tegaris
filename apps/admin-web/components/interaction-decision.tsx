'use client';
import { evidenceExportOriginalPresent } from '../lib/evidence-export-custody';
import { Box, Collapsible, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { readInteractionSnapshot, type InteractionSnapshot } from '../lib/interaction-review';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
  readerAdmissionKey,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
import { GovernedDecisionView } from './governed-decision';
import { interactionOriginalPresent } from '../lib/interaction-custody';
import { evidenceOriginalPresent } from '../lib/evidence-custody';
import { z } from 'zod';
import { DetailRow } from './info';
import { DataTable } from './data-table';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { createCiglGrantSchema } from '../../../services/control-api/src/configuration/cigl/grant-contract';
import {
  ciglAnalysisResponseSchema,
  createCiglAnalysisSchema,
  reviewCiglAnalysisSchema,
} from '../../../services/control-api/src/configuration/cigl/analysis-contract';
import { createCiglSettingsSchema } from '../../../services/control-api/src/configuration/cigl/settings-contract';
import { interactionSurfaces, interactionSubjectLabels } from '../lib/interaction';
import { InteractionSettingsOverview } from './interaction-settings-overview';
import {
  loadInteractionGrantMethod,
  loadInteractionAnalysisMethod,
} from '../lib/interaction-context';
import { loadRoleSummary } from '../lib/roles';
import { RoleLink } from './role-link';
import { CandidateBinding } from './candidate-binding';
function otherOriginalPresent() {
  try {
    return (
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      providerQualificationDraftPresent() ||
      interactionOriginalPresent() ||
      evidenceExportOriginalPresent() ||
      evidenceOriginalPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent()
    );
  } catch {
    return true;
  }
}
export function InteractionDecision({
  actor,
  value,
  refresh,
}: {
  actor: SimulationActor;
  value: InteractionSnapshot;
  refresh: () => Promise<unknown>;
}) {
  const grantStatus = z
    .object({
      targetRef: z.string(),
      expectedRevision: z.string(),
      status: z.enum(['ACTIVE', 'DISABLED']),
    })
    .safeParse(value.candidate.candidate);
  const grant = createCiglGrantSchema.safeParse(value.candidate.candidate);
  const analysis = createCiglAnalysisSchema.safeParse(value.candidate.candidate);
  const settings = createCiglSettingsSchema.safeParse(value.candidate.candidate);
  const review = reviewCiglAnalysisSchema.safeParse(value.candidate.candidate);
  const observation = z
    .object({ targetRef: z.string(), expectedRevision: z.string() })
    .safeParse(value.candidate.candidate);
  const reviewTarget =
    value.kind === 'cigl-review' && review.success ? review.data.targetRef : undefined;
  const reviewDigest =
    value.kind === 'cigl-review' && review.success ? review.data.review.analysisDigest : undefined;
  const observedActions = useQuery({
    queryKey: [
      'cigl-review-observation',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      reviewTarget,
      reviewDigest,
    ],
    enabled: !!reviewTarget && !!reviewDigest,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!reviewTarget || !reviewDigest) throw Error('Analysis unavailable');
      const params = new URLSearchParams({
        kind: 'cigl-analysis',
        resourceId: reviewTarget.slice(-36),
      });
      const response = await fetch(`/api/v1/ui/transaction-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const data = z
        .object({
          actor: simulationActor,
          kind: z.literal('cigl-analysis'),
          result: ciglAnalysisResponseSchema,
        })
        .parse(response.ok ? await response.json() : undefined);
      const observation = data.result.observation;
      if (
        !sameSimulationActor(data.actor, actor) ||
        data.result.analysisId !== reviewTarget ||
        !observation ||
        observation.analysisDigest !== reviewDigest
      )
        throw Error('Analysis changed');
      const interactions = z
        .array(
          z.object({
            callKind: z.string(),
            selector: z.array(z.number().int().min(0).max(255)).length(4).nullable(),
          }),
        )
        .max(2048)
        .parse(observation.analysis.interactions);
      if (
        observation.actions.some(({ interactionIndex }) => interactionIndex >= interactions.length)
      )
        throw Error('Analysis actions changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return new Map(
        observation.actions.map(({ actionDigest, interactionIndex }) => [
          actionDigest,
          interactions[interactionIndex]!,
        ]),
      );
    },
  });
  const grantDefinition =
    value.kind === 'cigl-grant' && grant.success ? grant.data.definition : undefined;
  const analysisDefinition =
    value.kind === 'cigl-analysis' && analysis.success ? analysis.data.definition : undefined;
  const bindingId = grantDefinition?.runtimeBindingId ?? analysisDefinition?.runtimeBindingId;
  const roleId = grantDefinition?.subject.kind === 'ROLE' ? grantDefinition.subject.id : undefined;
  const scope = [
    actor.sessionId,
    'PARTICIPANT',
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const method = useQuery({
    queryKey: ['interaction-grant-method', ...scope, bindingId, grantDefinition?.selector],
    enabled: !!bindingId && !!grantDefinition,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!bindingId || !grantDefinition) throw Error('Method unavailable');
      return loadInteractionGrantMethod(actor, bindingId, grantDefinition.selector, signal);
    },
  });
  const analysisMethod = useQuery({
    queryKey: [
      'interaction-analysis-method',
      ...scope,
      analysisDefinition?.contractMethodPolicyId,
      bindingId,
    ],
    enabled: !!bindingId && !!analysisDefinition,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!bindingId || !analysisDefinition) throw Error('Method unavailable');
      return loadInteractionAnalysisMethod(
        actor,
        bindingId,
        analysisDefinition.contractMethodPolicyId,
        signal,
      );
    },
  });
  const role = useQuery({
    queryKey: ['role-summary-detail', ...scope, roleId?.slice(-36)],
    enabled: !!roleId,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!roleId) throw Error('Role unavailable');
      return loadRoleSummary(actor, roleId.slice(-36), signal);
    },
  });
  const bindingView = bindingId && (
    <CandidateBinding actor={actor} bindingId={bindingId} label="contract deployment" />
  );
  const activation = z
    .object({
      targetRef: z.string(),
      expectedRevision: z.string(),
      profiles: z.array(z.object({ profileId: z.string(), profileRevision: z.string() })).max(64),
      policyRenewal: z.unknown().optional(),
      configurationTransition: z.unknown().optional(),
    })
    .safeParse(value.candidate.candidate);
  return (
    <Box className="mt-6">
      {value.kind === 'cigl-observation' && observation.success && (
        <Box mb="4">
          <h2 className="text-base font-semibold">Requested observation</h2>
          <dl>
            <DetailRow label="Analysis" help="The analysis receiving this signed observation.">
              <CopyValue value={observation.data.targetRef} label="analysis" />
            </DetailRow>
            <DetailRow
              label="Expected revision"
              help="The analysis revision included in this request."
            >
              {observation.data.expectedRevision}
            </DetailRow>
          </dl>
        </Box>
      )}
      {value.kind === 'cigl-review' && review.success && (
        <Box mb="4">
          <h2 className="text-base font-semibold">Requested action review</h2>
          <dl>
            <DetailRow label="Analysis" help="The analysis selected for review.">
              <CopyValue value={review.data.targetRef} label="analysis" />
            </DetailRow>
            <DetailRow
              label="Expected revision"
              help="The analysis revision included in this request."
            >
              {review.data.expectedRevision}
            </DetailRow>
            <DetailRow label="Actions" help="The number of actions included in this review.">
              {review.data.review.actions.length}
            </DetailRow>
            <DetailRow label="Additional program" help="Whether an additional program is included.">
              {review.data.review.program === null ? 'Not included' : 'Included'}
            </DetailRow>
          </dl>
          <DataTable className="mt-4">
            <thead>
              <tr>
                <th className="py-2 pr-4">Observed action</th>
                <th className="py-2">Maximum value (hex)</th>
              </tr>
            </thead>
            <tbody>
              {review.data.review.actions.map((action) => (
                <tr key={action.actionDigest} className="border-t border-[var(--ui-border)]">
                  <td className="py-2 pr-4">
                    {observedActions.data?.has(action.actionDigest) && (
                      <span className="mr-2">
                        {observedActions.data
                          .get(action.actionDigest)!
                          .callKind.replaceAll('_', ' ')}
                        {' · '}
                        {observedActions.data.get(action.actionDigest)!.selector
                          ? `0x${observedActions.data
                              .get(action.actionDigest)!
                              .selector!.map((byte) => byte.toString(16).padStart(2, '0'))
                              .join('')}`
                          : 'No selector'}
                      </span>
                    )}
                    <CopyValue value={action.actionDigest} label="action digest" />
                  </td>
                  <td className="py-2 font-mono text-xs break-all">
                    {action.maximumValue
                      .map((byte) => byte.toString(16).padStart(2, '0'))
                      .join('') === '0'.repeat(64)
                      ? '0'
                      : `0x${action.maximumValue.map((byte) => byte.toString(16).padStart(2, '0')).join('')}`}
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </Box>
      )}
      {value.kind === 'cigl-settings' && settings.success && (
        <Box mb="4">
          <h2 className="text-base font-semibold">Requested interaction settings</h2>
          <dl>
            <InteractionSettingsOverview definition={settings.data.definition} />
          </dl>
        </Box>
      )}
      {value.kind === 'cigl-grant' && grant.success && (
        <Box mb="4">
          <h2 className="text-base font-semibold">Requested method grant</h2>
          <dl>
            <DetailRow
              label="Contract deployment"
              help="The selected deployment; its name comes from current owner data."
            >
              {bindingView}
            </DetailRow>
            <DetailRow
              label="Method"
              help="The method selected for this grant, when its current name is available."
            >
              <Flex className="flex-wrap items-center gap-2">
                {method.data}
                <CopyValue
                  value={grant.data.definition.selector}
                  label="method selector"
                  showValue={!method.data}
                />
              </Flex>
            </DetailRow>
            <DetailRow
              label="Subject"
              help="The selected subject; role names come from current owner data."
            >
              <Flex className="flex-wrap items-center gap-2">
                {interactionSubjectLabels[grant.data.definition.subject.kind]}
                {grant.data.definition.subject.kind === 'ROLE' ? (
                  <RoleLink
                    roleId={grant.data.definition.subject.id}
                    label={role.data?.displayName ?? (role.isFetching ? 'Loading…' : undefined)}
                  />
                ) : (
                  'id' in grant.data.definition.subject && (
                    <CopyValue value={grant.data.definition.subject.id} label="subject" />
                  )
                )}
              </Flex>
            </DetailRow>
            <DetailRow
              label="Interaction surface"
              help="The interaction surface selected for this grant."
            >
              {interactionSurfaces.find((item) => item.value === grant.data.definition.surface)
                ?.label ?? grant.data.definition.surface}
            </DetailRow>
            <DetailRow label="Effect" help="The effect requested for this grant.">
              {grant.data.definition.effect === 'ALLOW' ? 'Allow' : 'Deny'}
            </DetailRow>
            <DetailRow
              label="Source revisions"
              help="The deployment and method revisions included in the request."
            >
              Deployment {grant.data.expectedRuntimeBindingRevision} · Method{' '}
              {grant.data.expectedMethodRevision}
            </DetailRow>
          </dl>
        </Box>
      )}
      {value.kind === 'cigl-analysis' && analysis.success && (
        <Box mb="4">
          <h2 className="text-base font-semibold">Requested analysis</h2>
          <dl>
            <DetailRow label="Runtime target" help="The target selected for this analysis.">
              <CopyValue value={analysis.data.definition.targetRuntimeId} label="runtime target" />
            </DetailRow>
            <DetailRow label="Target generation" help="The generation selected for this analysis.">
              <CopyValue
                value={analysis.data.definition.expectedGenerationDigest}
                label="target generation"
              />
            </DetailRow>
            <DetailRow
              label="Contract deployment"
              help="The selected deployment; its name comes from current owner data."
            >
              {bindingView}
            </DetailRow>
            <DetailRow
              label="Method policy"
              help="The selected policy; its method name comes from current owner data."
            >
              {analysisMethod.data && (
                <Text as="span" className="mr-2">
                  {analysisMethod.data}
                </Text>
              )}
              <CopyValue
                value={analysis.data.definition.contractMethodPolicyId}
                label="method policy"
                showValue={!analysisMethod.data}
              />
            </DetailRow>
            <DetailRow label="Workload" help="The workload selected for this analysis.">
              <CopyValue value={analysis.data.definition.workloadId} label="workload" />
            </DetailRow>
            <DetailRow
              label={
                'transactionHash' in analysis.data.definition
                  ? 'Transaction hash'
                  : 'Read intent digest'
              }
              help="The exact input bound to this analysis."
            >
              <CopyValue
                value={
                  'transactionHash' in analysis.data.definition
                    ? analysis.data.definition.transactionHash
                    : analysis.data.definition.callIntentDigest
                }
                label={
                  'transactionHash' in analysis.data.definition
                    ? 'transaction hash'
                    : 'read intent digest'
                }
              />
            </DetailRow>
            <DetailRow label="Validity" help="The requested analysis lifetime.">
              {analysis.data.definition.expiresInSeconds} seconds
            </DetailRow>
            <DetailRow
              label="Source revisions"
              help="The deployment and method revisions included in the request."
            >
              Deployment {analysis.data.definition.expectedRuntimeBindingRevision} · Method{' '}
              {analysis.data.definition.expectedMethodRevision}
            </DetailRow>
          </dl>
        </Box>
      )}
      {value.kind === 'cigl-grant-status' && grantStatus.success && (
        <Box mb="4">
          <h2 className="text-base font-semibold">Requested grant change</h2>
          <dl>
            <DetailRow label="Method grant" help="The grant selected for this change.">
              <CopyValue value={grantStatus.data.targetRef} label="method grant" />
            </DetailRow>
            <DetailRow label="Expected revision" help="The grant revision reviewed by the owner.">
              {grantStatus.data.expectedRevision}
            </DetailRow>
            <DetailRow label="Requested status" help="The status requested for this grant.">
              <StatusBadge label={grantStatus.data.status} />
            </DetailRow>
          </dl>
        </Box>
      )}
      {value.kind === 'cigl-activation' && activation.success && (
        <Box mb="4">
          <h2 className="text-base font-semibold">Requested profile activation</h2>
          <dl>
            <DetailRow label="Runtime target" help="The target selected for this activation.">
              <CopyValue value={activation.data.targetRef} label="runtime target" />
            </DetailRow>
            <DetailRow label="Expected revision" help="The target revision reviewed by the owner.">
              {activation.data.expectedRevision}
            </DetailRow>
            <DetailRow label="Profiles" help="The exact compiled profiles selected for activation.">
              <Box>
                {activation.data.profiles.map((profile) => (
                  <Flex key={profile.profileId} className="flex-wrap items-center gap-2">
                    <CopyValue value={profile.profileId} label="profile" />
                    <Text>Revision {profile.profileRevision}</Text>
                  </Flex>
                ))}
              </Box>
            </DetailRow>
            {activation.data.policyRenewal !== undefined && (
              <DetailRow
                label="Policy renewal"
                help="A policy renewal was included in this request."
              >
                Included
              </DetailRow>
            )}
            {activation.data.configurationTransition !== undefined && (
              <DetailRow
                label="Configuration transition"
                help="A configuration transition was included in this request."
              >
                Included
              </DetailRow>
            )}
          </dl>
        </Box>
      )}
      <Collapsible.Root className="text-sm">
        <Collapsible.Trigger className="cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
          View reviewed interaction candidate
        </Collapsible.Trigger>
        <Collapsible.Content>
          <Box
            as="pre"
            className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs"
          >
            {JSON.stringify(value.candidate.candidate, null, 2)}
          </Box>
        </Collapsible.Content>
      </Collapsible.Root>
      {value.candidate.redactedFields.length > 0 && (
        <Text className="mt-3 text-sm text-[var(--ui-muted)]">
          The signed receipt is withheld by the owner. Its digest and byte length are shown below;
          this view cannot independently verify the withheld bytes.
        </Text>
      )}
      {value.candidate.redactedFields.map((field) => (
        <Text key={field.field} className="mt-2 break-all text-xs text-[var(--ui-muted)]">
          {field.field}: {field.digest} · {field.byteLength} bytes
        </Text>
      ))}
      <GovernedDecisionView
        actor={actor}
        value={value}
        refresh={refresh}
        decisionKey={readerAdmissionDecisionKey}
        readSnapshot={readInteractionSnapshot}
        otherOriginalPresent={otherOriginalPresent}
        successText="The original approval was recorded. The maker must execute the interaction change; an approval does not install runtime authority."
        conflictText="Another saved governed decision needs attention in its original workspace."
        busyText="Another governed request is open in a different tab."
      />
    </Box>
  );
}

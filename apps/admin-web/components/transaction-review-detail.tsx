'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { PrincipalReference } from './principal-reference';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import {
  createProviderProfileSchema,
  providerQualificationSchema,
  updateProviderProfileSchema,
  providerRenewalAuthorizationSchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { digestJson } from '../lib/deployment-transaction';
import { providerReviewAction, providerReviewKinds } from '../lib/provider-review';
import {
  validateProviderDecisionSnapshot,
  type ProviderDecisionSnapshot,
} from '../lib/provider-qualification';
import { ProviderQualificationDecisionView } from './provider-qualification-decision';
import {
  validateModuleLifecycleSnapshot,
  type ModuleLifecycleSnapshot,
} from '../lib/module-lifecycle-review';
import { ModuleLifecycleDecision } from './module-lifecycle-decision';
import { InteractionDecision } from './interaction-decision';
import { validateInteractionSnapshot, type InteractionSnapshot } from '../lib/interaction-review';
import {
  validateModuleRegistrationSnapshot,
  type ModuleRegistrationSnapshot,
} from '../lib/module-registration';
import {
  moduleUpgradeCandidate,
  validateModuleUpgradeSnapshot,
  type ModuleUpgradeSnapshot,
} from '../lib/module-upgrade';
import { ModuleUpgradeSummary } from './module-upgrade-summary';

const ref = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const interactionRecordRoutes = {
  'cigl-analysis': ['analysis', 'analysisId', 'Interaction analysis'],
  'cigl-observation': ['analysis', 'analysisId', 'Interaction analysis'],
  'cigl-review': ['analysis', 'analysisId', 'Interaction analysis'],
  'cigl-grant': ['grant', 'grantId', 'Method grant'],
  'cigl-grant-status': ['grant', 'grantId', 'Method grant'],
  'cigl-settings': ['settings', 'ciglSettingsId', 'Interaction settings'],
} as const;

function interactionRecordLink(kind: string, resourceRef: string, result: unknown) {
  if (!Object.hasOwn(interactionRecordRoutes, kind)) return undefined;
  const [route, idField, label] =
    interactionRecordRoutes[kind as keyof typeof interactionRecordRoutes];
  const id = resourceRef.slice('urn:openpc:resource:'.length);
  const record = z.object({ [idField]: z.literal(resourceRef) }).safeParse(result);
  if (!record.success || !z.uuidv7().safeParse(id).success) return undefined;
  return { href: `/interactions/records/${route}/${id}`, label };
}

const schema = z.object({
  actor: simulationActor,
  kind: z.enum([
    'module-registration',
    'module-install',
    'module-enable',
    'module-upgrade',
    'provider-profile',
    'provider-qualification',
    'provider-observation-renewal',
    'cigl-analysis',
    'cigl-observation',
    'cigl-review',
    'cigl-grant',
    'cigl-grant-status',
    'cigl-settings',
    'cigl-activation',
  ]),
  approval: z.object({
    approvalRequestId: ref,
    actionIntentId: z.string(),
    candidateDigest: digest,
    state: z.string(),
    makerSubjectRef: ref,
    checkerSubjectRef: ref.nullable(),
  }),
  candidate: z.object({
    approvalRequestId: ref,
    actionIntentId: z.string(),
    candidateDigest: digest,
    resourceRef: ref,
    expectedRevision: z.string(),
    state: z.string(),
    expiresAt: z.string().datetime(),
    operationRef: z.string().nullable(),
    candidate: z.record(z.string(), z.unknown()).optional(),
    redactedFields: z.array(z.unknown()).optional(),
  }),
  result: z
    .union([
      z.object({ providerProfileId: ref, participantId: z.string() }),
      z.object({ moduleId: ref }),
      z.null(),
    ])
    .optional()
    .catch(undefined),
  operation: z
    .object({
      operationId: z.uuid(),
      state: z.string(),
      truthState: z.string(),
      revision: z.string(),
      updatedAt: z.string(),
    })
    .nullable()
    .optional(),
  operationUnavailable: z.boolean().optional(),
  resultUnavailable: z.boolean().optional(),
});
const labels = {
  'module-registration': 'Register module',
  'module-install': 'Install module',
  'module-enable': 'Enable module',
  'module-upgrade': 'Update modules',
  'provider-profile': 'Register provider',
  'provider-qualification': 'Qualify provider',
  'provider-observation-renewal': 'Renew provider observation',
  'cigl-analysis': 'Interaction analysis',
  'cigl-observation': 'Signed observation',
  'cigl-review': 'Interaction action review',
  'cigl-grant': 'Method grant',
  'cigl-grant-status': 'Method grant status',
  'cigl-settings': 'Interaction settings',
  'cigl-activation': 'Compiled profile activation',
} as const;
export function TransactionReviewDetail({
  id,
  family,
}: {
  id: string;
  family: 'module' | 'provider' | 'cigl';
}) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['transaction-review-detail', ...actorKey(session.data), family, id],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const response = await fetch(
        `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw Error('Review unavailable');
      const raw = await response.json();
      const value = schema.parse(raw);
      const exact = `urn:openpc:resource:${id}`;
      if (
        !sameSimulationActor(value.actor, actor.data) ||
        !value.kind.startsWith(`${family}-`) ||
        value.approval.approvalRequestId !== exact ||
        value.candidate.approvalRequestId !== exact ||
        value.candidate.actionIntentId !== value.approval.actionIntentId ||
        value.candidate.candidateDigest !== value.approval.candidateDigest
      )
        throw Error('Review scope changed');
      let interactionSnapshot: InteractionSnapshot | undefined;
      if (family === 'cigl') {
        try {
          interactionSnapshot = await validateInteractionSnapshot(actor.data, id, raw, signal);
        } catch {
          /* An incomplete projection cannot authorize a decision. */
        }
      }
      let providerDetails:
        | { kind: 'profile'; chainId: string; digest: string; reason: string }
        | {
            kind: 'qualification' | 'renewal';
            digest: string;
            reason: string;
            expectedRevision: string;
            renewalAuthorization?: z.infer<typeof providerRenewalAuthorizationSchema>;
          }
        | undefined;
      let providerSnapshot: ProviderDecisionSnapshot | undefined;
      let moduleRegistrationSnapshot: ModuleRegistrationSnapshot | undefined;
      let moduleUpgradeSnapshot: ModuleUpgradeSnapshot | undefined;
      let moduleSnapshot:
        | (ModuleLifecycleSnapshot & {
            release: {
              name: string;
              semanticVersion: string;
              manifestDigest: string;
              revision: string;
            };
          })
        | undefined;
      if (family === 'provider') {
        const providerKind = z.enum(providerReviewKinds).parse(value.kind);
        const expectedAction = await providerReviewAction(providerKind);
        if (value.candidate.actionIntentId !== expectedAction.id)
          throw Error('Provider action changed');
        if (value.candidate.candidate && value.candidate.redactedFields?.length === 0) {
          const schema =
            providerKind === 'provider-profile'
              ? createProviderProfileSchema
              : providerKind === 'provider-qualification'
                ? providerQualificationSchema
                : updateProviderProfileSchema;
          const body = schema.parse(value.candidate.candidate);
          if (
            body.actionIntentId !== expectedAction.id ||
            body.actionIntentDigest !== expectedAction.digest ||
            (await digestJson(body)) !== value.candidate.candidateDigest
          )
            throw Error('Provider candidate changed');
          if (providerKind === 'provider-profile') {
            const profile = createProviderProfileSchema.parse(body);
            if (profile.participantId !== `urn:openpc:participant:${actor.data.participantId}`)
              throw Error('Provider context changed');
            providerDetails = {
              kind: 'profile',
              chainId: profile.chainId,
              digest: profile.behaviorFingerprint,
              reason: profile.reason,
            };
          } else if (providerKind === 'provider-qualification') {
            const qualification = providerQualificationSchema.parse(body);
            if (
              qualification.targetRef !== value.candidate.resourceRef ||
              qualification.expectedRevision !== value.candidate.expectedRevision
            )
              throw Error('Provider target changed');
            providerDetails = {
              kind: 'qualification',
              digest: qualification.inputDigest,
              expectedRevision: qualification.expectedRevision,
              reason: qualification.reason,
            };
          } else {
            const renewal = updateProviderProfileSchema.parse(body);
            if (renewal.expectedRevision !== value.candidate.expectedRevision)
              throw Error('Provider revision changed');
            providerDetails = {
              kind: 'renewal',
              digest: renewal.replacementDigest,
              ...(renewal.renewalAuthorization && {
                renewalAuthorization: renewal.renewalAuthorization,
              }),
              expectedRevision: renewal.expectedRevision,
              reason: renewal.reason,
            };
          }
          try {
            providerSnapshot = await validateProviderDecisionSnapshot(actor.data, id, raw, signal);
          } catch {
            // A partial owner projection can still be read, but cannot authorize a decision.
          }
        }
      }
      if (
        family === 'module' &&
        (value.kind === 'module-install' || value.kind === 'module-enable')
      ) {
        try {
          moduleSnapshot = await validateModuleLifecycleSnapshot(actor.data, id, raw, signal);
        } catch {
          // The owner projection may be incomplete or the release may have changed.
        }
      }
      if (family === 'module' && value.kind === 'module-registration') {
        try {
          moduleRegistrationSnapshot = await validateModuleRegistrationSnapshot(
            actor.data,
            id,
            raw,
            signal,
          );
        } catch {
          // An incomplete owner projection cannot authorize a decision.
        }
      }
      if (family === 'module' && value.kind === 'module-upgrade') {
        try {
          moduleUpgradeSnapshot = await validateModuleUpgradeSnapshot(actor.data, id, raw, signal);
        } catch {
          // An incomplete owner projection cannot authorize a decision.
        }
      }
      if (
        family !== 'cigl' &&
        value.result &&
        (value.candidate.state !== 'CONSUMED' ||
          ('providerProfileId' in value.result
            ? family !== 'provider' ||
              value.result.providerProfileId !== value.candidate.resourceRef ||
              value.result.participantId !== `urn:openpc:participant:${actor.data.participantId}`
            : family !== 'module' || value.result.moduleId !== value.candidate.resourceRef))
      )
        throw Error('Owner result scope changed');
      if (
        value.operation &&
        (value.candidate.state !== 'CONSUMED' ||
          value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)
      )
        throw Error('Operation scope changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Session unavailable');
      const checked = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(checked, actor.data)) throw Error('Context changed');
      return {
        ...value,
        interactionRecord:
          family === 'cigl' &&
          value.candidate.state === 'CONSUMED' &&
          value.resultUnavailable !== true
            ? interactionRecordLink(value.kind, value.candidate.resourceRef, raw.result)
            : undefined,
        providerDetails,
        interactionSnapshot,
        providerSnapshot,
        moduleSnapshot,
        moduleRegistrationSnapshot,
        moduleUpgradeSnapshot,
      };
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this review.</p>
      </Box>
    );
  const item = query.isError ? undefined : query.data;
  const lookupHref =
    family === 'module'
      ? '/modules/reviews'
      : family === 'provider'
        ? '/providers/reviews'
        : '/interactions';
  const lookupLabel =
    family === 'module'
      ? 'Module reviews'
      : family === 'provider'
        ? 'Provider request lookup'
        : 'Interaction governance';
  const title =
    family === 'module'
      ? 'Module review'
      : family === 'provider'
        ? 'Provider request'
        : 'Interaction request';
  return (
    <Box className="w-full min-w-0">
      <BackLink href={lookupHref}>{lookupLabel}</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{item ? labels[item.kind] : title}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Approval and candidate owner records
          </Text>
        </div>
        {item?.moduleSnapshot &&
          actor.success &&
          item.moduleSnapshot.approval.state === 'APPROVED' &&
          item.moduleSnapshot.candidate.state === 'APPROVED' &&
          item.moduleSnapshot.approval.makerSubjectRef ===
            `urn:openpc:resource:${actor.data.principalId}` && (
            <Button asChild className="primary">
              <Link
                href={`/modules/${item.moduleSnapshot.candidate.resourceRef.slice(-36)}/${item.moduleSnapshot.kind === 'module-install' ? 'install' : 'enable'}?approvalId=${id}`}
              >
                Continue original approval
              </Link>
            </Button>
          )}
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Approval', 'Candidate', 'Expires', 'Maker']}
          status={`Loading ${title.toLowerCase()}…`}
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>{title} unavailable</h2>
          <p>The owner could not provide this exact review for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        item && (
          <>
            <h2 className="mb-3 text-base font-semibold">Review status</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Approval" help="The approval owner's recorded state.">
                <StatusBadge label={item.approval.state} />
              </DetailRow>
              <DetailRow
                label="Candidate"
                help="The candidate owner's recorded state; separate from approval."
              >
                <StatusBadge label={item.candidate.state} />
              </DetailRow>
              <DetailRow
                label="Operation"
                help="The original committed operation state when returned by its owner."
              >
                {item.operation ? (
                  <StatusBadge label={item.operation.state} />
                ) : item.operationUnavailable ? (
                  'Owner read unavailable'
                ) : (
                  'Not returned in this read'
                )}
              </DetailRow>
              <DetailRow
                label="Expires"
                help="The candidate's recorded expiry; the device clock is not an authority decision."
              >
                {new Date(item.candidate.expiresAt).toLocaleString()}
                {Date.parse(item.candidate.expiresAt) < Date.now() && (
                  <span className="ml-2 text-xs text-[var(--ui-warning)]">
                    Past on device clock
                  </span>
                )}
              </DetailRow>
              <DetailRow label="Maker" help="The principal that prepared the approval.">
                {actor.success && family === 'cigl' ? (
                  <PrincipalReference
                    actor={actor.data}
                    reference={item.approval.makerSubjectRef}
                    label="maker reference"
                  />
                ) : (
                  <CopyValue value={item.approval.makerSubjectRef} label="maker reference" />
                )}
              </DetailRow>
              <DetailRow label="Checker" help="The selected independent reviewer, when recorded.">
                {item.approval.checkerSubjectRef ? (
                  actor.success && family === 'cigl' ? (
                    <PrincipalReference
                      actor={actor.data}
                      reference={item.approval.checkerSubjectRef}
                      label="checker reference"
                    />
                  ) : (
                    <CopyValue value={item.approval.checkerSubjectRef} label="checker reference" />
                  )
                ) : (
                  'Not specified'
                )}
              </DetailRow>
              {item.interactionRecord && (
                <DetailRow
                  label="Owner record"
                  help="The exact interaction record returned by its owner."
                >
                  <Link
                    className="font-semibold text-[var(--blue)]"
                    href={item.interactionRecord.href}
                  >
                    {item.interactionRecord.label}
                  </Link>
                </DetailRow>
              )}
              {family !== 'cigl' && item.result && (
                <DetailRow
                  label="Owner record"
                  help="The resource returned for this candidate. Compare the original operation state before concluding that its change was applied."
                >
                  <Link
                    className="font-semibold text-[var(--blue)]"
                    href={
                      'providerProfileId' in item.result
                        ? `/providers/${item.result.providerProfileId.slice(-36)}`
                        : `/modules/${item.result.moduleId.slice(-36)}`
                    }
                  >
                    View {family === 'provider' ? 'provider' : 'module'} record
                  </Link>
                </DetailRow>
              )}
            </dl>
            {family === 'provider' && (
              <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
                <h2 className="mb-3 text-base font-semibold">Provider request details</h2>
                {item.providerDetails ? (
                  <dl className="m-0 max-w-[1000px]">
                    {item.providerDetails.kind === 'profile' ? (
                      <>
                        <DetailRow
                          label="Chain"
                          help="The chain recorded in the reviewed candidate."
                        >
                          {item.providerDetails.chainId}
                        </DetailRow>
                        <DetailRow
                          label="Endpoint secret"
                          help="The candidate names a secret reference; credentials are not displayed."
                        >
                          Reference configured
                        </DetailRow>
                      </>
                    ) : (
                      <>
                        <DetailRow
                          label="Provider"
                          help="The exact provider targeted by the reviewed candidate."
                        >
                          <Link href={`/providers/${item.candidate.resourceRef.slice(-36)}`}>
                            View provider record
                          </Link>
                        </DetailRow>
                        <DetailRow
                          label="Expected revision"
                          help="The provider revision bound to the request."
                        >
                          {item.providerDetails.expectedRevision}
                        </DetailRow>
                      </>
                    )}
                    <DetailRow
                      label={
                        item.providerDetails.kind === 'qualification'
                          ? 'Qualification input'
                          : 'Behavior fingerprint'
                      }
                      help="The exact digest included in the reviewed candidate."
                    >
                      <CopyValue value={item.providerDetails.digest} label="provider digest" />
                    </DetailRow>
                    {item.providerDetails.kind === 'renewal' &&
                      item.providerDetails.renewalAuthorization && (
                        <>
                          <DetailRow
                            label="Automatic requalification until"
                            help="Repeated checks of this exact approved provider are authorized until this UTC time."
                          >
                            {item.providerDetails.renewalAuthorization.validUntil}
                          </DetailRow>
                          <DetailRow
                            label="Original qualification"
                            help="The completed observation that binds the probe corpus and connection."
                          >
                            <CopyValue
                              value={
                                item.providerDetails.renewalAuthorization
                                  .qualificationObservationDigest
                              }
                              label="qualification digest"
                            />
                          </DetailRow>
                          <DetailRow
                            label="Runtime configuration"
                            help="The current configuration this authorization is bound to."
                          >
                            <CopyValue
                              value={item.providerDetails.renewalAuthorization.configurationDigest}
                              label="configuration digest"
                            />
                          </DetailRow>
                        </>
                      )}
                    <DetailRow label="Reason" help="The reason included in the reviewed candidate.">
                      <span className="whitespace-pre-wrap break-words">
                        {item.providerDetails.reason}
                      </span>
                    </DetailRow>
                  </dl>
                ) : (
                  <Text className="text-sm text-[var(--ui-muted)]">
                    The owner did not provide a complete, unredacted candidate in this read. Open
                    the original request to review its details.
                  </Text>
                )}
              </section>
            )}
            {item.moduleSnapshot && (
              <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
                <h2 className="mb-3 text-base font-semibold">Module request details</h2>
                <dl className="m-0 max-w-[1000px]">
                  <DetailRow label="Module" help="The release bound to this request.">
                    <Link href={`/modules/${item.candidate.resourceRef.slice(-36)}`}>
                      {item.moduleSnapshot.release.name}
                    </Link>
                  </DetailRow>
                  <DetailRow
                    label="Version"
                    help="The current release version from the module owner."
                  >
                    {item.moduleSnapshot.release.semanticVersion}
                  </DetailRow>
                  <DetailRow
                    label="Reviewed revision"
                    help="The exact release revision bound to the candidate."
                  >
                    {item.candidate.expectedRevision}
                  </DetailRow>
                  <DetailRow
                    label="Manifest digest"
                    help="The manifest fingerprint read from the current release."
                  >
                    <CopyValue
                      value={item.moduleSnapshot.release.manifestDigest}
                      label="manifest digest"
                    />
                  </DetailRow>
                  <DetailRow label="Reason" help="The reason included in the reviewed request.">
                    <span className="whitespace-pre-wrap break-words">
                      {String(item.moduleSnapshot.candidate.candidate.reason)}
                    </span>
                  </DetailRow>
                </dl>
              </section>
            )}
            {item.moduleRegistrationSnapshot && (
              <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
                <h2 className="mb-3 text-base font-semibold">Module registration details</h2>
                <dl className="m-0 max-w-[1000px]">
                  <DetailRow label="Module" help="The exact name in the registration request.">
                    {String(item.moduleRegistrationSnapshot.candidate.candidate.name)}
                  </DetailRow>
                  <DetailRow label="Version" help="The exact release version in the request.">
                    {String(item.moduleRegistrationSnapshot.candidate.candidate.semanticVersion)}
                  </DetailRow>
                  <DetailRow label="Support profile" help="The support profile in the request.">
                    {String(item.moduleRegistrationSnapshot.candidate.candidate.supportProfile)}
                  </DetailRow>
                  <DetailRow label="Manifest digest" help="The exact release manifest fingerprint.">
                    <CopyValue
                      value={String(
                        item.moduleRegistrationSnapshot.candidate.candidate.manifestDigest,
                      )}
                      label="manifest digest"
                    />
                  </DetailRow>
                  <DetailRow label="Reason" help="The reason included in the registration request.">
                    <span className="whitespace-pre-wrap break-words">
                      {String(item.moduleRegistrationSnapshot.candidate.candidate.reason)}
                    </span>
                  </DetailRow>
                </dl>
              </section>
            )}
            {item.moduleUpgradeSnapshot && (
              <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
                <h2 className="mb-3 text-base font-semibold">Module successor group</h2>
                <ModuleUpgradeSummary
                  candidate={moduleUpgradeCandidate.parse(
                    item.moduleUpgradeSnapshot.candidate.candidate,
                  )}
                />
              </section>
            )}
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              {family === 'cigl' && item.operation?.state === 'SUCCEEDED'
                ? 'The recorded operation succeeded. Runtime installation and effective access remain separate.'
                : family === 'cigl' ||
                    item.providerSnapshot ||
                    item.moduleSnapshot ||
                    item.moduleRegistrationSnapshot ||
                    item.moduleUpgradeSnapshot
                  ? 'Approval does not establish that the operation was committed or installed.'
                  : 'The exact candidate could not be verified, so a decision is unavailable. Approval does not establish that the operation was committed or installed.'}
            </Text>
            {item.providerSnapshot && (
              <ProviderQualificationDecisionView
                actor={actor.data}
                value={item.providerSnapshot}
                refresh={() => query.refetch()}
              />
            )}
            {item.moduleSnapshot && (
              <ModuleLifecycleDecision
                actor={actor.data}
                value={item.moduleSnapshot}
                refresh={() => query.refetch()}
              />
            )}
            {item.moduleRegistrationSnapshot && (
              <ModuleLifecycleDecision
                actor={actor.data}
                value={item.moduleRegistrationSnapshot}
                refresh={() => query.refetch()}
              />
            )}
            {item.moduleUpgradeSnapshot && (
              <ModuleLifecycleDecision
                actor={actor.data}
                value={item.moduleUpgradeSnapshot}
                refresh={() => query.refetch()}
              />
            )}
            {family === 'cigl' && item.interactionSnapshot && (
              <InteractionDecision
                actor={actor.data}
                value={item.interactionSnapshot}
                refresh={() => query.refetch()}
              />
            )}
            {family === 'cigl' && !item.interactionSnapshot && (
              <Text className="mt-5 text-sm text-[var(--ui-warning)]">
                The exact interaction candidate could not be verified, so a decision is unavailable.
              </Text>
            )}
            {item.operation?.state === 'WRITE_AMBIGUITY' && (
              <Text
                role="status"
                className="mt-4 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
              >
                The original operation has an unknown write outcome. Keep its reference and
                reconcile it with the owner before considering a retry.
              </Text>
            )}
            {item.resultUnavailable && (
              <Text className="mt-3 text-sm text-[var(--ui-warning)]">
                The owner did not provide the resource readback in this request.
              </Text>
            )}
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Approval ID" help="The exact approval request reference.">
                  <CopyValue value={item.approval.approvalRequestId} label="approval ID" />
                </DetailRow>
                <DetailRow
                  label="Candidate digest"
                  help="The digest of the exact reviewed candidate."
                >
                  <CopyValue value={item.candidate.candidateDigest} label="candidate digest" />
                </DetailRow>
                <DetailRow label="Resource" help="The resource referenced by this candidate.">
                  <CopyValue value={item.candidate.resourceRef} label="resource reference" />
                </DetailRow>
                <DetailRow
                  label="Expected revision"
                  help="The resource revision this candidate expects."
                >
                  {item.candidate.expectedRevision}
                </DetailRow>
                {item.candidate.operationRef && (
                  <DetailRow
                    label="Operation"
                    help="The owner-recorded operation reference, when available."
                  >
                    <CopyValue value={item.candidate.operationRef} label="operation reference" />
                  </DetailRow>
                )}
              </dl>
            </details>
          </>
        )
      )}
    </Box>
  );
}

'use client';
import { BackLink } from './back-link';
import { verifySessionActor } from '../lib/verify-session-actor';
import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { RoleLink } from './role-link';
import { BlockedSubjects } from './blocked-subjects';

const recipient = z.object({
  version: z.union([z.literal(1), z.literal(2)]),
  requiredRoles: z.array(z.string()).min(1),
  blockedSubjects: z
    .array(
      z.discriminatedUnion('kind', [
        z.object({ kind: z.literal('HUMAN'), identitySubjectId: z.uuidv7() }),
        z.object({
          kind: z.literal('WORKLOAD'),
          workloadId: z.string().regex(/^urn:openpc:workload:[0-9a-f-]{36}$/),
        }),
      ]),
    )
    .max(4096),
  maximumAdditionalRecipients: z.number().int().nonnegative(),
  namedSet: z
    .object({
      ownerParticipantId: z.uuid(),
      setId: z.uuid(),
      version: z.string(),
      digest: z.string(),
    })
    .nullable(),
});
const profile = z.object({
  version: z.union([z.literal(1), z.literal(2)]),
  profileId: z.uuid(),
  runtimeTargetId: z.uuid(),
  chainId: z.string(),
  networkId: z.string(),
  factProducerWorkloadId: z.string(),
  providers: z.array(
    z.object({
      providerProfileId: z.uuid(),
      providerProfileDigest: z.string(),
    }),
  ),
  finality: z.object({
    ruleId: z.string(),
    confirmations: z.number(),
    requiredObservations: z.number(),
  }),
  maximumStalenessMs: z.number(),
});
const policy = z.object({
  contractMethodPolicyId: z.string(),
  runtimeBindingId: z.string(),
  canonicalSignature: z.string(),
  effect: z.enum(['READ', 'WRITE']),
  requiredRoles: z.array(z.string()),
  approvalRequirement: z.string(),
  mfaRequirement: z.string(),
  environments: z.array(z.string()),
  state: z.string(),
  revision: z.string(),
  ptvRecipientPolicy: recipient.nullable(),
  ptvFactAdmissionProfile: profile.nullable(),
});
export function MethodPolicyDetail({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const reference = `urn:openpc:resource:${id}`;
  const query = useQuery({
    queryKey: ['method-policy', ...actorKey(session.data), reference],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams({
        category: 'methods',
        id: reference,
      });
      const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Method policy unavailable');
      const data = z
        .object({
          actor: simulationActor,
          item: z.object({ category: z.literal('methods'), record: policy }),
        })
        .parse(await response.json());
      if (
        !sameSimulationActor(data.actor, actor.data) ||
        data.item.record.contractMethodPolicyId !== reference
      )
        throw Error('Policy context changed');
      const value = data.item.record;
      if (Boolean(value.ptvRecipientPolicy) !== Boolean(value.ptvFactAdmissionProfile))
        throw Error('Incomplete PTV configuration');
      await verifySessionActor(actor.data, session.data?.contextMode, signal);
      return value;
    },
    refetchOnWindowFocus: false,
  });
  const value = query.isError ? undefined : query.data;
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this method policy.</p>
      </Box>
    );
  const bindingId = value?.runtimeBindingId.match(/^urn:openpc:resource:([0-9a-f-]{36})$/)?.[1];
  return (
    <Box className="max-w-[1100px]">
      {bindingId && (
        <BackLink href={`/contracts/${bindingId}?tab=methods`}>Contract methods</BackLink>
      )}
      <div className="mb-7 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Method policy</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {value?.canonicalSignature ?? 'Contract method configuration'}
          </Text>
        </div>
      </div>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['State', 'Effect', 'Required roles', 'Approval', 'Authentication']}
          status="Loading method policy…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Method policy unavailable</h2>
          <p>The owner could not provide this policy for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : value ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Method permissions</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="State" help="The method policy owner’s recorded state.">
              <StatusBadge label={value.state} />
            </DetailRow>
            <DetailRow label="Effect" help="The method effect configured on this policy.">
              {value.effect}
            </DetailRow>
            <DetailRow label="Required roles" help="Roles required for the configured method.">
              {value.requiredRoles.length
                ? value.requiredRoles.map((role) => (
                    <div key={role}>
                      <RoleLink roleId={role} />
                    </div>
                  ))
                : 'None recorded'}
            </DetailRow>
            <DetailRow label="Approval" help="The method policy's approval requirement.">
              {value.approvalRequirement}
            </DetailRow>
            <DetailRow
              label="Authentication"
              help="The method policy's authentication requirement."
            >
              {value.mfaRequirement}
            </DetailRow>
            <DetailRow label="Environments" help="Environments recorded on this method policy.">
              {value.environments.join(', ') || 'None recorded'}
            </DetailRow>
          </dl>
          <h2 className="mt-8 mb-3 text-base font-semibold">Private transaction visibility</h2>
          {value.ptvRecipientPolicy && value.ptvFactAdmissionProfile ? (
            <>
              {value.ptvRecipientPolicy.namedSet && (
                <Box
                  role="status"
                  className="mb-4 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm"
                >
                  This policy records a Named Set restriction. Current private transaction
                  simulation and submission do not support this restriction.
                </Box>
              )}
              <dl className="m-0 max-w-[1000px]">
                <DetailRow
                  label="Sender eligibility"
                  help="Reading a transaction always requires separate access."
                >
                  {value.ptvRecipientPolicy.version === 1 ? 'Writer and viewer' : 'Writer'}
                </DetailRow>
                <DetailRow
                  label="Viewer roles"
                  help="Roles required for eligible additional viewers; this is not the audience of a particular transaction."
                >
                  {value.ptvRecipientPolicy.requiredRoles.map((role) => (
                    <div key={role}>
                      <RoleLink roleId={role} />
                    </div>
                  ))}
                </DetailRow>
                <DetailRow
                  label="Additional viewers"
                  help="The maximum number of explicitly selected additional viewers per transaction."
                >
                  {value.ptvRecipientPolicy.maximumAdditionalRecipients}
                </DetailRow>
                <DetailRow
                  label="Blocked subjects"
                  help="Number of explicitly blocked subjects in the configured recipient policy."
                >
                  {value.ptvRecipientPolicy.blockedSubjects.length}
                </DetailRow>
                <DetailRow label="Named set" help="Whether a named eligibility set is configured.">
                  {value.ptvRecipientPolicy.namedSet ? 'Configured' : 'None configured'}
                </DetailRow>
                <DetailRow
                  label="Fact target"
                  help="The target bound in the Fact admission profile, not proof of current installation."
                >
                  {z.uuidv7().safeParse(value.ptvFactAdmissionProfile.runtimeTargetId).success && (
                    <Link
                      href={`/targets/${value.ptvFactAdmissionProfile.runtimeTargetId}`}
                      className="mr-2 font-semibold"
                    >
                      View target
                    </Link>
                  )}
                  <CopyValue
                    value={value.ptvFactAdmissionProfile.runtimeTargetId}
                    label="target ID"
                  />
                </DetailRow>
                <DetailRow
                  label="Chain"
                  help="The chain and network configured for Fact admission."
                >
                  {value.ptvFactAdmissionProfile.chainId} ·{' '}
                  {value.ptvFactAdmissionProfile.networkId}
                </DetailRow>
                <DetailRow
                  label="Finality"
                  help="The configured confirmation and independent observation requirements."
                >
                  {value.ptvFactAdmissionProfile.finality.confirmations} confirmations ·{' '}
                  {value.ptvFactAdmissionProfile.finality.requiredObservations} observations
                </DetailRow>
              </dl>
              <Text className="mt-5 text-sm text-[var(--ui-muted)]">
                The selected audience is per transaction. This configuration does not establish Fact
                admission, installation or effective access.
              </Text>
              {value.ptvRecipientPolicy.blockedSubjects.length > 0 && (
                <BlockedSubjects subjects={value.ptvRecipientPolicy.blockedSubjects} />
              )}
              <Link href="/guides/ptv" className="mt-3 inline-block text-sm font-semibold">
                View client guidance
              </Link>
            </>
          ) : (
            <Text className="text-sm text-[var(--ui-muted)]">
              No private transaction visibility configuration is recorded for this method.
            </Text>
          )}
          <details className="mt-6 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4 max-w-[1000px]">
              <DetailRow label="Policy ID" help="The exact method policy identifier.">
                <CopyValue value={value.contractMethodPolicyId} label="policy ID" />
              </DetailRow>
              <DetailRow label="Revision" help="The method policy owner's revision.">
                {value.revision}
              </DetailRow>
              {value.ptvFactAdmissionProfile && (
                <>
                  <DetailRow
                    label="Fact profile ID"
                    help="The configured Fact admission profile identifier."
                  >
                    <CopyValue
                      value={value.ptvFactAdmissionProfile.profileId}
                      label="Fact profile ID"
                    />
                  </DetailRow>
                  <DetailRow
                    label="Fact producer"
                    help="The workload identity recorded in the Fact admission profile."
                  >
                    <CopyValue
                      value={value.ptvFactAdmissionProfile.factProducerWorkloadId}
                      label="Fact producer workload ID"
                    />
                  </DetailRow>
                  <DetailRow
                    label="Finality rule"
                    help="The exact finality rule referenced by the profile."
                  >
                    <CopyValue
                      value={value.ptvFactAdmissionProfile.finality.ruleId}
                      label="finality rule ID"
                    />
                  </DetailRow>
                  <DetailRow
                    label="Maximum staleness"
                    help="The profile's maximum permitted observation age in milliseconds."
                  >
                    {value.ptvFactAdmissionProfile.maximumStalenessMs.toLocaleString()} ms
                  </DetailRow>
                  <DetailRow
                    label="Provider profiles"
                    help="Provider profile identifiers and digests recorded in this Fact profile; qualification is separate."
                  >
                    {value.ptvFactAdmissionProfile.providers.map((provider) => (
                      <div key={provider.providerProfileId} className="mb-2">
                        {z.uuidv7().safeParse(provider.providerProfileId).success && (
                          <Link
                            href={`/providers/${provider.providerProfileId}`}
                            className="mr-2 font-semibold"
                          >
                            View provider
                          </Link>
                        )}
                        <CopyValue value={provider.providerProfileId} label="provider profile ID" />{' '}
                        <CopyValue
                          value={provider.providerProfileDigest}
                          label="provider profile digest"
                        />
                      </div>
                    ))}
                  </DetailRow>
                </>
              )}
              {value.ptvRecipientPolicy?.namedSet && (
                <>
                  <DetailRow
                    label="Named set owner"
                    help="The Participant owning the named eligibility set."
                  >
                    <CopyValue
                      value={value.ptvRecipientPolicy.namedSet.ownerParticipantId}
                      label="named set owner ID"
                    />
                  </DetailRow>
                  <DetailRow label="Named set ID" help="The exact named eligibility set reference.">
                    <CopyValue
                      value={value.ptvRecipientPolicy.namedSet.setId}
                      label="named set ID"
                    />
                  </DetailRow>
                  <DetailRow
                    label="Named set version"
                    help="The recorded version of the named eligibility set."
                  >
                    {value.ptvRecipientPolicy.namedSet.version}
                  </DetailRow>
                  <DetailRow
                    label="Named set digest"
                    help="The exact digest of the named eligibility set."
                  >
                    <CopyValue
                      value={value.ptvRecipientPolicy.namedSet.digest}
                      label="named set digest"
                    />
                  </DetailRow>
                </>
              )}
            </dl>
          </details>
        </>
      ) : null}
    </Box>
  );
}

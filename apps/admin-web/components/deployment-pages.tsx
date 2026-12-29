'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, Boxes, FileCode2, Network, ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { deploymentContextResponseSchema } from '../../../services/control-api/src/configuration/deployment/context-contract';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';

const steps = [
  {
    title: 'Inspect installed context',
    description: 'Read the selected runtime target and its installed deployment sources.',
    href: '/deployments/readiness',
    icon: Network,
  },
  {
    title: 'Publish deployment policy',
    description:
      'Define the exact artifact, creation route and transaction limits for independent review.',
    href: '/deployments/policy',
    icon: ShieldCheck,
  },
  {
    title: 'Prepare policies and authority',
    description: 'Review roles, providers and policy versions before submitting a deployment.',
    href: '/policies/sets',
    icon: ShieldCheck,
  },
  {
    title: 'Review contract inventory',
    description: 'Inspect registered contracts, methods and events.',
    href: '/contracts',
    icon: FileCode2,
  },
  {
    title: 'Configure constructor checks',
    description:
      'Set strict trace limits and required post-mine comparison for constructor execution.',
    href: '/interactions/manage?view=constructor',
    icon: ShieldCheck,
  },
  {
    title: 'Authorize native value',
    description: 'When the deployment sends value, review a separate one-use wallet authorization.',
    href: '/deployments/native-value',
    icon: ShieldCheck,
  },
  {
    title: 'Prepare deployment intent',
    description: 'Review the unsigned transaction and request independent approval.',
    href: '/deployments/intent',
    icon: Boxes,
  },
  {
    title: 'Submit signed deployment',
    description: 'Review the exact signed transaction against its prepared intent.',
    href: '/deployments/submission',
    icon: Boxes,
  },
];
export function DeploymentOverview() {
  return (
    <Box className="max-w-[1100px]">
      <Flex className="items-start justify-between gap-4">
        <h1>Contract deployments</h1>
        <Link className="secondary" href="/deployments/reviews">
          Find request
        </Link>
      </Flex>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Prepare the authority, policy and installed runtime context for a contract deployment.
      </Text>
      <div className="mt-8 grid gap-4 md:grid-cols-2">
        {steps.map(({ title, description, href, icon: Icon }) => (
          <Link
            key={title}
            href={href}
            className="rounded-lg border border-[var(--ui-border)] p-5 hover:border-[var(--ui-hover-border)]"
          >
            <Flex className="items-center gap-3">
              <Icon size={20} aria-hidden="true" />
              <h2 className="font-semibold">{title}</h2>
            </Flex>
            <Text className="mt-3 text-sm leading-6 text-[var(--ui-muted)]">{description}</Text>
            <span className="mt-4 inline-flex items-center gap-2 text-sm text-[var(--ui-link)]">
              Open <ArrowRight size={15} />
            </span>
          </Link>
        ))}
      </div>
    </Box>
  );
}
export function DeploymentReadinessPage() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Target', 'State']} status="Loading workspace…" />;
  if (!actor.success) return <Box className="state">Workspace context is unavailable.</Box>;
  return <Readiness key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Readiness({ actor }: { actor: SimulationActor }) {
  const [input, setInput] = useState(''),
    [selected, setSelected] = useState(''),
    [error, setError] = useState('');
  const query = useQuery({
    queryKey: [
      'deployment-context',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      selected,
    ],
    enabled: !!selected,
    refetchOnWindowFocus: false,
    retry: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/deployment-context?${new URLSearchParams({ targetId: selected })}`,
        { cache: 'no-store', signal },
      );
      const payload = z
        .object({ actor: simulationActor, result: deploymentContextResponseSchema })
        .parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(payload.actor, actor) ||
        payload.result.targetRef !== `urn:openpc:resource:${selected}`
      )
        throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return payload.result;
    },
  });
  const value = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/deployments">Deployments</BackLink>
      <h1>Installed deployment context</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect the current source chain for a runtime target.
      </Text>
      <form
        className="mt-6 max-w-[650px]"
        onSubmit={(event) => {
          event.preventDefault();
          const next = input.trim().replace(/^urn:openpc:resource:/u, '');
          if (!z.uuidv7().safeParse(next).success) {
            setSelected('');
            setError('Enter the exact runtime target UUID or resource reference.');
            return;
          }
          setError('');
          if (next === selected) void query.refetch();
          else setSelected(next);
        }}
      >
        <FloatingInput
          label="Runtime target"
          required
          value={input}
          onChange={(event) => {
            setInput(event.target.value);
            setSelected('');
            setError('');
          }}
        />
        <Flex className="justify-end">
          <Button type="submit" className="primary cursor-pointer" disabled={query.isFetching}>
            Read installed context
          </Button>
        </Flex>
      </form>
      {error && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
          {error}
        </Text>
      )}
      {query.isFetching && (
        <DetailsSkeleton
          labels={['State', 'Revision', 'Custody']}
          status="Reading installed context…"
        />
      )}
      {query.isError && (
        <Box className="state">
          <h2>Context unavailable</h2>
          <p>The target owner could not provide this information in the current workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      )}
      {value && !query.isFetching && (
        <>
          <dl className="mt-6 max-w-[1000px]">
            <DetailRow label="Target" help="The selected runtime target.">
              <CopyValue value={value.targetRef} label="target" />
            </DetailRow>
            <DetailRow label="Native state" help="The target’s recorded native state.">
              {value.nativeState}
            </DetailRow>
            <DetailRow label="Revision" help="The target source revision.">
              {value.revision}
            </DetailRow>
            <DetailRow
              label="Signed custody matched"
              help="Whether the recorded signed source custody matched."
            >
              {value.custodyMatched ? 'Yes' : 'No'}
            </DetailRow>
            <DetailRow
              label="Authenticated RPC health"
              help="This source read does not probe authenticated RPC."
            >
              Not observed
            </DetailRow>
            <DetailRow
              label="Caller credential qualification"
              help="This source read does not qualify caller credentials."
            >
              Not observed
            </DetailRow>
            <DetailRow
              label="Installed workload"
              help="The workload recorded in the installed source chain."
            >
              {value.installed ? (
                <CopyValue value={value.installed.workloadId} label="workload" />
              ) : (
                'Unavailable'
              )}
            </DetailRow>
          </dl>
          <h2 className="mt-7 font-semibold">Installed deployment policies</h2>
          {value.installed ? (
            value.installed.deployments.length ? (
              value.installed.deployments.map((policy) => (
                <Box
                  key={policy.deploymentPolicyId}
                  className="mt-3 rounded-md border border-[var(--ui-border)] p-4"
                >
                  <CopyValue value={policy.deploymentPolicyId} label="deployment policy" />
                  <Text className="mt-2 text-sm">
                    Chain {policy.chainId} · Expires {policy.expiresAt}
                  </Text>
                  <Text className="mt-2 text-sm text-[var(--ui-muted)]">
                    Required roles: {policy.requiredRoles.join(', ') || 'None recorded'}
                  </Text>
                  <details className="mt-3 text-sm">
                    <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
                      View policy details
                    </summary>
                    <dl className="mt-3">
                      <DetailRow label="Network ID" help="The recorded network identifier.">
                        {policy.networkId}
                      </DetailRow>
                      <DetailRow label="Definition digest" help="The installed policy definition.">
                        <CopyValue value={policy.definitionDigest} label="definition digest" />
                      </DetailRow>
                      <DetailRow label="Genesis digest" help="The recorded network genesis.">
                        <CopyValue value={policy.genesisDigest} label="genesis digest" />
                      </DetailRow>
                      <DetailRow
                        label="Restricted constructor support"
                        help="Configuration support does not prove a successful trace."
                      >
                        {policy.constructorCiglSupported ? 'Supported' : 'Not supported'}
                      </DetailRow>
                      <DetailRow
                        label="Constructor settings"
                        help="The installed constructor settings reference."
                      >
                        {policy.constructorSettingsId ? (
                          <CopyValue
                            value={policy.constructorSettingsId}
                            label="constructor settings"
                          />
                        ) : (
                          'Unavailable'
                        )}
                      </DetailRow>
                      <DetailRow
                        label="Constructor profile"
                        help="The installed constructor profile digest."
                      >
                        {policy.constructorProfileDigest ? (
                          <CopyValue
                            value={policy.constructorProfileDigest}
                            label="constructor profile"
                          />
                        ) : (
                          'Unavailable'
                        )}
                      </DetailRow>
                      {policy.constructorLimits && (
                        <DetailRow
                          label="Constructor limits"
                          help="Limits recorded for the installed configuration."
                        >{`Depth ${policy.constructorLimits.maxDepth}, frames ${policy.constructorLimits.maxFrames}, response ${policy.constructorLimits.maxResponseBytes} bytes, timeout ${policy.constructorLimits.timeoutMs} ms`}</DetailRow>
                      )}
                    </dl>
                  </details>
                </Box>
              ))
            ) : (
              <Text className="mt-3 text-sm text-[var(--ui-muted)]">
                No deployment publication is installed in this configuration.
              </Text>
            )
          ) : (
            <Text className="mt-3 text-sm text-[var(--ui-muted)]">
              The installed source chain could not be established.
            </Text>
          )}
          <details className="mt-6 text-sm">
            <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4">
              {Object.entries({
                'Desired capsule': value.desiredCapsuleDigest,
                'Active capsule': value.activeCapsuleDigest,
                'Policy generation': value.policyGenerationDigest,
                'Configuration digest': value.configurationDigest,
              }).map(([label, digest]) => (
                <DetailRow key={label} label={label} help="Recorded source metadata.">
                  {digest ? <CopyValue value={digest} label={label} /> : 'Unavailable'}
                </DetailRow>
              ))}
            </dl>
            <h3 className="mt-4 font-semibold">Installed provider artifacts</h3>
            {value.installed?.providers.map((provider) => (
              <dl key={provider.providerProfileId}>
                <DetailRow label="Provider profile" help="Installed artifact identity.">
                  <CopyValue value={provider.providerProfileId} label="provider" />
                </DetailRow>
                <DetailRow label="Artifact digest" help="The installed signed artifact digest.">
                  <CopyValue value={provider.artifactDigest} label="artifact digest" />
                </DetailRow>
              </dl>
            ))}
          </details>
          <Box className="mt-6 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
            This source read grants no authority and does not establish authenticated RPC health or
            credential qualification.
          </Box>
        </>
      )}
    </Box>
  );
}

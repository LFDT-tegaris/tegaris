'use client';
import { z } from 'zod';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';

const ptvSummary = z.object({
  ptvRecipientPolicy: z.object({
    version: z.union([z.literal(1), z.literal(2)]),
    requiredRoles: z.array(z.string()),
    blockedSubjects: z.array(z.unknown()),
    maximumAdditionalRecipients: z.number(),
    namedSet: z.object({ setId: z.string(), version: z.string(), digest: z.string() }).nullable(),
  }),
  ptvFactAdmissionProfile: z.object({
    profileId: z.string(),
    runtimeTargetId: z.string(),
    factProducerWorkloadId: z.string(),
    chainId: z.string(),
    networkId: z.string(),
    providers: z.array(z.unknown()),
    finality: z.object({
      ruleId: z.string(),
      confirmations: z.number(),
      requiredObservations: z.number(),
    }),
    maximumStalenessMs: z.number(),
  }),
});
export function MethodPtvSummary({ candidate }: { candidate: Record<string, unknown> }) {
  const value = ptvSummary.safeParse(candidate);
  if (!value.success) return null;
  const { ptvRecipientPolicy: policy, ptvFactAdmissionProfile: fact } = value.data;
  return (
    <>
      <DetailRow
        label="Sender eligibility"
        help="Reading a transaction always requires separate access."
      >
        {policy.version === 1 ? 'Writer and viewer' : 'Writer'}
      </DetailRow>
      <DetailRow label="Private viewers" help="Viewer eligibility is separate from RPC access.">
        {policy.requiredRoles.join(', ')}
      </DetailRow>
      <DetailRow label="Additional viewers" help="The maximum number of additional recipients.">
        {policy.maximumAdditionalRecipients}
      </DetailRow>
      <DetailRow label="Blocked identities" help="The reviewed explicit blocklist.">
        {policy.blockedSubjects.length}
      </DetailRow>
      <DetailRow
        label="Named Set"
        help="The saved set version, if specified. Current private submission does not support this restriction."
      >
        {policy.namedSet ? (
          <span className="inline-flex items-center gap-2">
            <CopyValue value={policy.namedSet.setId} label="Named Set" />
            <span>· version {policy.namedSet.version}</span>
          </span>
        ) : (
          'Not required'
        )}
      </DetailRow>
      <DetailRow label="Fact source" help="The fact admission profile reviewed with this method.">
        <CopyValue value={fact.profileId} label="Fact source" />
      </DetailRow>
      <DetailRow label="Runtime target" help="The target configured in the Fact admission profile.">
        <CopyValue value={fact.runtimeTargetId} label="runtime target" />
      </DetailRow>
      <DetailRow label="Fact service" help="The configured Fact producer workload.">
        <CopyValue value={fact.factProducerWorkloadId} label="Fact service" />
      </DetailRow>
      <DetailRow label="Fact network" help="The configured chain and network.">
        {fact.chainId} · {fact.networkId}
      </DetailRow>
      <DetailRow label="Finality rule" help="The exact configured finality rule.">
        <CopyValue value={fact.finality.ruleId} label="finality rule" />
      </DetailRow>
      <DetailRow
        label="Providers and finality"
        help="The exact settings are available in the complete request."
      >
        {fact.providers.length} providers · {fact.finality.confirmations} confirmations ·{' '}
        {fact.finality.requiredObservations} observations
      </DetailRow>
      <DetailRow label="Maximum fact age" help="The configured freshness bound.">
        {fact.maximumStalenessMs.toLocaleString()} ms
      </DetailRow>
    </>
  );
}

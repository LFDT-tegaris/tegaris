import { Text } from '@chakra-ui/react';
import { type FactRetirementSummary as Summary } from '../lib/fact-retirement';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
export function FactRetirementSummary({ value }: { value: Summary }) {
  return (
    <section className="mt-5">
      <h2 className="text-base font-semibold">
        Exact {value.class === 'ADMITTED_FACT' ? 'Fact' : 'candidate'} payload
      </h2>
      <dl className="mt-3">
        <DetailRow label="Evidence" help="The source record bound by the owner.">
          <CopyValue value={value.evidenceId} label="evidence reference" />
        </DetailRow>
        <DetailRow label="Candidate" help="The exact candidate identity.">
          <CopyValue value={value.candidateId} label="candidate" />
        </DetailRow>
        {value.class === 'ADMITTED_FACT' ? (
          <>
            <DetailRow label="Fact" help="The exact Fact identity.">
              <CopyValue value={value.factId} label="Fact" />
            </DetailRow>
            <DetailRow label="Fact generation" help="The bound generation.">
              {value.factGenerationId} · {value.canonicalGeneration}
            </DetailRow>
            <DetailRow label="Signed Fact digest" help="The signed Fact bound to the source.">
              <CopyValue value={value.signedFactDigest} label="signed Fact digest" />
            </DetailRow>
          </>
        ) : (
          <>
            <DetailRow label="Generation" help="The candidate generation and partition.">
              {value.generationId} · {value.partitionId}
            </DetailRow>
            <DetailRow label="Payload digest" help="The selected payload digest.">
              <CopyValue value={value.payloadDigest} label="payload digest" />
            </DetailRow>
          </>
        )}
        <DetailRow label="Payload size" help="Size of the selected payload.">
          {value.payloadBytes} bytes
        </DetailRow>
        <DetailRow label="Retention policy" help="The selected owner policy.">
          <CopyValue value={value.retentionPolicyId} label="retention policy" />
        </DetailRow>
        <DetailRow label="Installed target" help="The selected store digest.">
          <CopyValue value={value.hostDigest} label="target digest" />
        </DetailRow>
        <DetailRow
          label="Archive acknowledgements"
          help="Acknowledgements bound to the archived source."
        >
          {value.archiveAcknowledgements}
        </DetailRow>
      </dl>
      <Text className="mt-3 text-sm text-[var(--ui-muted)]">
        Approval covers the exact source. Current holds, policy, references and native conditions
        are checked at admission and execution. The physical result is a separate owner record.
      </Text>
    </section>
  );
}

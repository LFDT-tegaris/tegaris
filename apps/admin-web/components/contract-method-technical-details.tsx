import { Box } from '@chakra-ui/react';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';

const labels = {
  resourceId: 'Planned resource ID',
  abiArtifactId: 'ABI',
  abiDigest: 'ABI digest',
  selector: 'Method selector',
  argumentRuleVersionId: 'Argument rule version',
  rpcMethodPolicyDigest: 'RPC method policy digest',
  nestedCallSetDigest: 'Nested call set digest',
} as const;
export const contractMethodTechnicalFields = new Set<string>(Object.keys(labels));

export function ContractMethodTechnicalDetails({
  candidate,
  candidateDigest,
  resourceRef,
}: {
  candidate: Record<string, unknown>;
  candidateDigest: string;
  resourceRef?: string;
}) {
  return (
    <Box as="dl" className="mb-4 max-w-[1000px]">
      {resourceRef && (
        <DetailRow label="Resource" help="The candidate resource reference.">
          <CopyValue value={resourceRef} label="resource" />
        </DetailRow>
      )}
      <DetailRow label="Candidate digest" help="The immutable candidate identifier.">
        <CopyValue value={candidateDigest} label="candidate digest" />
      </DetailRow>
      {Object.entries(labels).map(([field, label]) => {
        const value = candidate[field];
        return typeof value === 'string' && value ? (
          <DetailRow key={field} label={label} help="Included in the exact request.">
            <CopyValue value={value} label={label} />
          </DetailRow>
        ) : null;
      })}
    </Box>
  );
}

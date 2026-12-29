'use client';
import { Box, Text } from '@chakra-ui/react';
import { z } from 'zod';
import { moduleUpgradeCandidate } from '../lib/module-upgrade';
import { CopyValue } from './copy-value';
import { DataTable } from './data-table';
import { DetailRow } from './info';

export function ModuleUpgradeSummary({
  candidate,
}: {
  candidate: z.infer<typeof moduleUpgradeCandidate>;
}) {
  return (
    <Box>
      <Text className="mb-4 text-sm text-[var(--ui-muted)]">
        Approval covers this entire successor group. Installation and current runtime adoption
        remain separate.
      </Text>
      <dl className="m-0 max-w-[1000px]">
        <DetailRow
          label="Comparison"
          help="The prepared comparison evidence selected for the owner review."
        >
          <CopyValue value={candidate.evidence.comparisonDigest} label="comparison digest" />
        </DetailRow>
        <DetailRow
          label="Source generation"
          help="The exact source generation included in this group."
        >
          <CopyValue value={candidate.sourceDigest} label="source digest" />
        </DetailRow>
        <DetailRow
          label="Successor generation"
          help="The exact successor generation included in this group."
        >
          <CopyValue value={candidate.successorDigest} label="successor digest" />
        </DetailRow>
        <DetailRow
          label="Preservation"
          help="The evidence binding retained releases and configurations."
        >
          <CopyValue value={candidate.evidence.preservationDigest} label="preservation digest" />
        </DetailRow>
        <DetailRow label="Reason" help="The reason included in the reviewed request.">
          {candidate.reason}
        </DetailRow>
      </dl>
      <h3 className="mb-3 mt-6 text-base font-semibold">Successor modules</h3>
      <DataTable>
        <thead>
          <tr>
            <th>Module</th>
            <th>Current</th>
            <th>Successor</th>
            <th>Revision</th>
          </tr>
        </thead>
        <tbody>
          {candidate.members.map((m) => (
            <tr key={m.targetRef}>
              <td>{m.moduleId}</td>
              <td>{m.currentVersion}</td>
              <td>{m.successorVersion}</td>
              <td>{m.expectedRevision}</td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      <details className="mt-4 text-sm text-[var(--ui-muted)]">
        <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
          View exact member fingerprints
        </summary>
        <Box className="mt-3 space-y-4">
          {candidate.members.map((m) => (
            <dl key={m.targetRef} className="m-0">
              <DetailRow
                label={m.moduleId}
                help="The exact installation reference in this successor group."
              >
                <CopyValue value={m.targetRef} label="module reference" />
              </DetailRow>
              <DetailRow label="Current manifest" help="The current manifest fingerprint.">
                <CopyValue value={m.currentManifestDigest} label="current manifest digest" />
              </DetailRow>
              <DetailRow label="Successor manifest" help="The successor manifest fingerprint.">
                <CopyValue value={m.successorManifestDigest} label="successor manifest digest" />
              </DetailRow>
              <DetailRow label="Current generation" help="The expected current generation.">
                {m.currentGeneration}
              </DetailRow>
            </dl>
          ))}
        </Box>
      </details>
    </Box>
  );
}

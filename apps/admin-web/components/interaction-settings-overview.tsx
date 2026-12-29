import type { CiglSettingsDefinition } from '../../../services/control-api/src/configuration/cigl/settings-contract';
import { DetailRow } from './info';

export function InteractionSettingsOverview({
  definition,
}: {
  definition: CiglSettingsDefinition;
}) {
  const checks = [
    definition.enforcement.ethCall && 'Read calls',
    definition.enforcement.ethEstimateGas && 'Gas estimates',
    definition.enforcement.prepareWrite && 'Write preparation',
    definition.enforcement.rawSubmission && 'Signed transaction submission',
    definition.enforcement.deploymentConstructors && 'Deployment constructors',
    definition.enforcement.runtimeTraceForWrites && 'Write traces',
  ]
    .filter(Boolean)
    .join(', ');
  return (
    <>
      <DetailRow label="Mode" help="The configured settings mode.">
        {definition.mode === 'HYBRID_STRICT' ? 'Hybrid strict' : 'Off'}
      </DetailRow>
      <DetailRow label="Scope" help="The configured chain scope.">
        {definition.scope.kind === 'ALL_CHAINS' ? 'All chains' : 'Specific chain'}
      </DetailRow>
      {definition.scope.kind === 'CHAIN' && (
        <>
          <DetailRow label="Chain ID" help="The chain included in these settings.">
            {definition.scope.chainId}
          </DetailRow>
          <DetailRow label="Network" help="The network included in these settings.">
            {definition.scope.networkId}
          </DetailRow>
        </>
      )}
      <DetailRow
        label="Configured checks"
        help="The interaction surfaces selected in these settings."
      >
        {checks || 'None selected'}
      </DetailRow>
      <DetailRow label="Trace limits" help="The limits recorded in these settings.">
        Depth {definition.traceLimits.maxDepth}, frames {definition.traceLimits.maxFrames}, response{' '}
        {definition.traceLimits.maxResponseBytes} bytes, timeout {definition.traceLimits.timeoutMs}{' '}
        ms
      </DetailRow>
      <DetailRow label="Post-mine check" help="Whether post-mine checking is configured.">
        {definition.postMine.enabled ? 'Enabled' : 'Disabled'}
      </DetailRow>
    </>
  );
}

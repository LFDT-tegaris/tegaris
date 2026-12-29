import { Text } from '@chakra-ui/react';
import type { z } from 'zod';
import { assignmentGrant } from '../lib/workbench-shared/components/grant-workflow-contract';
import { BoundedReferences } from './bounded-references';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';

export function PlatformHandoffAssignmentSummary({
  grant,
}: {
  grant: z.infer<typeof assignmentGrant>;
}) {
  return (
    <dl className="mt-5 max-w-[1000px]">
      <DetailRow label="Administrator" help="The declared successor principal.">
        <CopyValue label="principal ID" value={grant.principalId} />
      </DetailRow>
      <DetailRow label="Assignment" help="The exact assignment from the preparation.">
        <CopyValue label="assignment ID" value={grant.id} />
      </DetailRow>
      <DetailRow label="Envelope" help="The declared administrator envelope.">
        <CopyValue label="envelope ID" value={grant.authorityEnvelopeId} />
      </DetailRow>
      <DetailRow label="Role" help="The declared administration role.">
        {grant.roleId ? <CopyValue label="role ID" value={grant.roleId} /> : 'Unavailable'}
      </DetailRow>
      <DetailRow label="Actions" help="The administrative actions allowed by this assignment.">
        {grant.actionIntentIds.length ? (
          <BoundedReferences values={grant.actionIntentIds} label="administrative actions" />
        ) : (
          'None'
        )}
      </DetailRow>
      <DetailRow label="Resources" help="The resources within the declared assignment.">
        <BoundedReferences values={grant.resourceIds} label="resources" />
      </DetailRow>
      <DetailRow label="Risk classes" help="The risk classes in the declared assignment.">
        {grant.riskClasses.join(', ') || 'None'}
      </DetailRow>
      <DetailRow label="Valid from" help="The beginning of the assignment validity.">
        {new Date(grant.validFrom).toLocaleString()}
      </DetailRow>
      <DetailRow label="Valid until" help="The end of the assignment validity.">
        {grant.validUntil ? new Date(grant.validUntil).toLocaleString() : 'Unavailable'}
      </DetailRow>
      <DetailRow
        label="Approval and authentication"
        help="Requirements on the declared assignment."
      >
        <Text>Independent approval and fresh authentication required.</Text>
      </DetailRow>
    </dl>
  );
}

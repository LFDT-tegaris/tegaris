import { DetailTabs } from './detail-tabs';

export function PlatformParticipantTabs({
  id,
  selected,
}: {
  id: string;
  selected: 'overview' | 'envelopes' | 'approvals' | 'invitation';
}) {
  const base = `/platform/participants/${id}`;
  return (
    <DetailTabs
      label="Participant views"
      items={[
        {
          href: base,
          label: 'Permission envelopes',
          selected: selected === 'envelopes' || selected === 'overview',
        },
        {
          href: `${base}/authority/reviews`,
          label: 'Approvals',
          selected: selected === 'approvals',
        },
        {
          href: `${base}/invitation`,
          label: 'First administrator invitation',
          selected: selected === 'invitation',
        },
      ]}
    />
  );
}

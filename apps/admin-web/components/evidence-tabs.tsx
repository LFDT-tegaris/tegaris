import { DetailTabs } from './detail-tabs';
export function EvidenceTabs({
  selected,
}: {
  selected: 'records' | 'exports' | 'holds' | 'retention' | 'reviews' | 'deletions' | 'protected';
}) {
  return (
    <DetailTabs
      label="Evidence views"
      items={[
        { href: '/evidence', label: 'Records', selected: selected === 'records' },
        { href: '/evidence/exports', label: 'Exports', selected: selected === 'exports' },
        { href: '/evidence/holds', label: 'Holds', selected: selected === 'holds' },
        { href: '/evidence/retention', label: 'Retention', selected: selected === 'retention' },
        { href: '/evidence/reviews', label: 'Approvals', selected: selected === 'reviews' },
        { href: '/evidence/deletion', label: 'Deletion', selected: selected === 'deletions' },
        {
          href: '/evidence/protected-delivery',
          label: 'Protected proof',
          selected: selected === 'protected',
        },
      ]}
    />
  );
}

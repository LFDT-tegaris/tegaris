import Link from 'next/link';
import { DetailTabs } from '../../components/detail-tabs';
import { Gate } from '../../components/gate';
import { RoleCatalogue } from '../../components/role-catalogue';
export default function Page() {
  return (
    <div className="w-full min-w-0">
      <div className="page-head">
        <div>
          <h1>Roles</h1>
          <p>Inspect roles recorded for your Participant workspace.</p>
        </div>
        <Link href="/roles/manage" className="primary ml-auto">
          Create role
        </Link>
      </div>
      <DetailTabs
        label="Role views"
        items={[
          { href: '/roles', label: 'Roles', selected: true },
          { href: '/roles/reviews', label: 'Approvals', selected: false },
        ]}
      />
      <Gate>
        <RoleCatalogue />
      </Gate>
    </div>
  );
}

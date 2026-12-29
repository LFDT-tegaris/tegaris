import { Gate } from '../../components/gate';
import { TargetCatalogue } from '../../components/target-catalogue';
import Link from 'next/link';
import { Plus } from 'lucide-react';
export default function Page() {
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Runtime targets</h1>
          <p>Inspect the runtime targets available in your Participant workspace.</p>
        </div>
        <Link className="primary ml-auto" href="/targets/create">
          <Plus size={16} /> Record target
        </Link>
      </div>
      <Gate>
        <TargetCatalogue />
      </Gate>
    </>
  );
}

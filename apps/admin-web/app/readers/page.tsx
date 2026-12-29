import Link from 'next/link';
import { Gate } from '../../components/gate';
import { ReaderDirectory } from '../../components/reader-directory';
import { PageActionItem, PageActionsMenu } from '../../components/page-actions';
import { Plus } from 'lucide-react';

export default function Readers() {
  return (
    <div className="w-full min-w-0">
      <div className="page-head">
        <div>
          <h1>Simulation readers</h1>
          <p>Find human assignments available for event visibility simulation.</p>
        </div>
        <div className="flex items-center gap-2">
          <Link className="primary" href="/wallet-bindings/create">
            <Plus size={16} aria-hidden="true" /> Bind a wallet
          </Link>
          <PageActionsMenu>
            <PageActionItem value="access-reviews">
              <Link href="/assignments/reviews">Access reviews</Link>
            </PageActionItem>
            <PageActionItem value="wallet-binding-reviews">
              <Link href="/wallet-bindings/reviews">Wallet binding reviews</Link>
            </PageActionItem>
          </PageActionsMenu>
        </div>
      </div>
      <Gate>
        <ReaderDirectory />
      </Gate>
    </div>
  );
}

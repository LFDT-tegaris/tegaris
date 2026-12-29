import { notFound } from 'next/navigation';
import Link from 'next/link';
import { Gate } from '../../../components/gate';
import { LifecycleList } from '../../../components/lifecycle-list';
import { isLifecycleKind } from '../../../lib/lifecycle';
export default async function Page({ params }: { params: Promise<{ kind: string }> }) {
  const { kind } = await params;
  if (!isLifecycleKind(kind)) notFound();
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Policy lifecycle</h1>
          <p>Inspect policy approvals, releases and activations in your Participant workspace.</p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            className="secondary inline-flex cursor-pointer items-center"
            href="/lifecycle/reservations"
          >
            Reserve a name
          </Link>
          {kind === 'activations' && (
            <Link
              className="primary inline-flex cursor-pointer items-center"
              href="/lifecycle/stage"
            >
              Stage activation
            </Link>
          )}
        </div>
      </div>
      <Gate>
        <LifecycleList kind={kind} />
      </Gate>
    </>
  );
}

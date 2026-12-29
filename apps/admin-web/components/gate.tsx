'use client';
import { AlertTriangle, ArrowUpRight, LockKeyhole } from 'lucide-react';
import { useSession } from './session';
import { SignIn } from './sign-in';
import { SessionSkeleton } from './details-skeleton';
import { ContextSelection } from './context-selection';
export function Gate({
  children,
  platformOverview = false,
}: {
  children: React.ReactNode;
  platformOverview?: boolean;
}) {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  if (session.isError)
    return (
      <div className="state">
        <AlertTriangle />
        <h2>Session unavailable</h2>
        <p>The session service could not be reached. Your existing session has been preserved.</p>
        <button className="secondary" onClick={() => session.refetch()}>
          Try again
        </button>
      </div>
    );
  if (!session.data?.authenticated) return <SignIn localEnabled={session.data?.enabled === true} />;
  if (platformOverview && session.data.contextMode === 'PLATFORM')
    return (
      <div className="state">
        <h2>Platform administration</h2>
        <p>Manage Participants and Platform security in the Platform workspace.</p>
        <a className="primary" href="/platform">
          Open Platform administration <ArrowUpRight size={16} />
        </a>
      </div>
    );
  if (session.data.contextMode !== 'PARTICIPANT') {
    const contexts = session.data.availableContexts ?? [];
    return (
      <div className="state">
        <LockKeyhole />
        <h2>Choose a Participant workspace</h2>
        {contexts.length && session.data.sessionId ? (
          <ContextSelection
            sessionId={session.data.sessionId}
            contexts={contexts}
            revalidate={() => session.refetch()}
            autoSelectSingle
          />
        ) : (
          <p>No Participant workspace is available for this account. Contact your administrator.</p>
        )}
      </div>
    );
  }
  return <>{children}</>;
}

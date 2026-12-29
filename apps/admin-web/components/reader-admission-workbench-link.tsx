'use client';
import { useEffect, useState, type ReactNode } from 'react';
import { readerAdmissionPresent } from '../lib/reader-admission';
import { readerSetupPresent } from '../lib/reader-setup';
import { Menu } from '@chakra-ui/react';
import { PageActionItem } from './page-actions';
export function ReaderAdmissionWorkbenchLink({
  children,
  href = '/configure/settings?view=sources&section=lookup',
  className = 'secondary',
  menu = false,
}: {
  children: ReactNode;
  href?: string;
  className?: string;
  menu?: boolean;
}) {
  const [blocked, setBlocked] = useState(false);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    if (!menu) return;
    const update = () => {
      setBlocked(readerAdmissionPresent() || readerSetupPresent());
      setReady(true);
    };
    update();
    window.addEventListener('storage', update);
    return () => window.removeEventListener('storage', update);
  }, [menu]);
  if (menu && !ready)
    return (
      <Menu.Item value="reader-workbench-checking" disabled>
        Checking saved setup…
      </Menu.Item>
    );
  if (menu && blocked)
    return (
      <Menu.Item value="reader-workbench-blocked" disabled>
        Check saved setup first
      </Menu.Item>
    );
  if (menu)
    return (
      <PageActionItem value="reader-workbench">
        <a
          href={href}
          onClick={(event) => {
            if (readerAdmissionPresent() || readerSetupPresent()) {
              event.preventDefault();
              setBlocked(true);
            }
          }}
        >
          {children}
        </a>
      </PageActionItem>
    );
  return (
    <>
      <a
        className={className}
        href={href}
        onClick={(event) => {
          if (readerAdmissionPresent() || readerSetupPresent()) {
            event.preventDefault();
            setBlocked(true);
          }
        }}
      >
        {children}
      </a>
      {blocked && (
        <span role="alert" className="text-xs text-[var(--ui-warning)]">
          Check the saved setup or admission before opening Workbench.
        </span>
      )}
    </>
  );
}

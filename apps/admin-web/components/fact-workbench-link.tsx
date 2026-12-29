'use client';
import { useEffect, useState, type ReactNode } from 'react';
import { Menu } from '@chakra-ui/react';
import { PageActionItem } from './page-actions';
import { factAdmissionKey } from '../lib/fact-admission';
export function FactWorkbenchLink({
  children,
  menu = false,
}: {
  children: ReactNode;
  menu?: boolean;
}) {
  const [safe, setSafe] = useState<boolean>();
  function check() {
    try {
      return localStorage.getItem(factAdmissionKey) === null;
    } catch {
      return false;
    }
  }
  useEffect(() => {
    const update = () => setSafe(check());
    update();
    window.addEventListener('storage', update);
    return () => window.removeEventListener('storage', update);
  }, []);
  if (safe === undefined)
    return (
      <span
        aria-busy="true"
        className="inline-block h-8 w-36 animate-pulse rounded bg-[var(--ui-subtle)]"
      />
    );
  if (menu && !safe)
    return (
      <Menu.Item value="fact-unavailable" disabled>
        Check saved admission first
      </Menu.Item>
    );
  if (menu && safe)
    return (
      <PageActionItem value="fact-workbench">
        <a
          href="/operate/facts"
          onClick={(event) => {
            if (!check()) {
              event.preventDefault();
              setSafe(false);
            }
          }}
        >
          {children}
        </a>
      </PageActionItem>
    );
  if (!safe)
    return (
      <span className="text-xs text-[var(--ui-warning)]">
        Check the saved admission before opening an older Workbench.
      </span>
    );
  return (
    <a
      href="/operate/facts"
      className="secondary"
      onClick={(event) => {
        if (!check()) {
          event.preventDefault();
          setSafe(false);
        }
      }}
    >
      {children}
    </a>
  );
}

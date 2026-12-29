'use client';

import { useState, type ReactNode } from 'react';
import { hasPlatformBootstrapOriginal } from '../lib/platform-bootstrap-custody';

export function PlatformBootstrapWorkbenchLink({
  href,
  className,
  children,
}: {
  href: string;
  className?: string;
  children: ReactNode;
}) {
  const [blocked, setBlocked] = useState(false);
  return (
    <>
      <a
        href={href}
        className={className}
        onClick={(event) => {
          if (hasPlatformBootstrapOriginal()) {
            event.preventDefault();
            setBlocked(true);
          }
        }}
      >
        {children}
      </a>
      {blocked && (
        <span role="alert" className="block text-sm text-[var(--ui-warning)]">
          Check the saved Participant approval decision before opening the existing Workbench.
        </span>
      )}
    </>
  );
}

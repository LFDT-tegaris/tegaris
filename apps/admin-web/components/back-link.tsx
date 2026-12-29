import Link from 'next/link';
import { ArrowLeft } from 'lucide-react';
import type { ComponentProps, ReactNode } from 'react';

export function BackLink({
  href,
  children,
}: {
  href: ComponentProps<typeof Link>['href'];
  children: ReactNode;
}) {
  return (
    <Link
      href={href}
      className="mb-[18px] inline-flex cursor-pointer items-center gap-[7px] text-[13px] text-[var(--ui-text)] hover:text-[var(--ui-link)] focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[var(--ui-link)]"
    >
      <ArrowLeft size={15} aria-hidden="true" /> {children}
    </Link>
  );
}

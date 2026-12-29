import Link from 'next/link';

export function DetailTabs({
  label,
  items,
  onNavigate,
}: {
  label: string;
  items: { href: string; label: string; selected: boolean }[];
  onNavigate?: () => void;
}) {
  return (
    <nav aria-label={label} className="mt-[28px] mb-[25px] flex gap-[4px]">
      {items.map((item) => (
        <Link
          key={item.href}
          href={item.href}
          aria-current={item.selected ? 'page' : undefined}
          onClick={onNavigate}
          className="cursor-pointer rounded-[6px] px-[16px] py-[10px] font-semibold text-[var(--ui-muted)] hover:text-[var(--blue)] hover:no-underline aria-[current=page]:bg-[var(--ui-subtle)] aria-[current=page]:text-[var(--ui-text)]"
        >
          {item.label}
        </Link>
      ))}
    </nav>
  );
}

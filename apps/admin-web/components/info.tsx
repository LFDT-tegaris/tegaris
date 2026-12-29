'use client';
import { useId, useState } from 'react';
export function Info({ label, text }: { label: string; text: string }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span
      className="relative inline-flex shrink-0"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        className="inline-flex h-[15px] w-[15px] shrink-0 items-center justify-center rounded-[3px] border border-[var(--ui-info-border)] bg-[var(--ui-surface)] p-0 text-[10px] leading-[12px] font-semibold text-[var(--ui-muted)]"
        aria-label={`About ${label}`}
        aria-describedby={id}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen(!open)}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.stopPropagation();
            setOpen(false);
          }
        }}
      >
        i
      </button>
      <span
        id={id}
        role="tooltip"
        className="absolute top-[23px] left-0 z-30 w-[245px] rounded-md border border-[var(--border)] bg-[var(--ui-surface)] p-[10px] text-xs leading-normal font-normal text-[var(--ink)] shadow-[0_5px_18px_#22354e20]"
        hidden={!open}
      >
        {text}
      </span>
    </span>
  );
}
export function DetailRow({
  label,
  help,
  children,
}: {
  label: string;
  help: string;
  children: React.ReactNode;
}) {
  return (
    <div className="grid grid-cols-[200px_minmax(0,1fr)] gap-8 py-2 leading-6 [&>dt]:flex [&>dt]:items-center [&>dt]:gap-[9px] [&>dt]:font-medium [&>dd]:m-0 [&>dd]:min-w-0 [&>dd]:[overflow-wrap:anywhere]">
      <dt>
        <Info label={label} text={help} />
        {label}
      </dt>
      <dd>{children}</dd>
    </div>
  );
}

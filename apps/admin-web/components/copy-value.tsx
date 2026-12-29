'use client';
import { Check, Copy } from 'lucide-react';
import { useState } from 'react';
export function CopyValue({
  value,
  label,
  showValue = true,
}: {
  value: string;
  label: string;
  showValue?: boolean;
}) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'error'>('idle');
  const short = value.length > 24 ? `${value.slice(0, 10)}…${value.slice(-6)}` : value;
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setStatus('copied');
    } catch {
      setStatus('error');
    }
  }
  return (
    <span className="inline-flex items-center gap-[7px] font-mono text-xs text-[var(--ui-muted)]">
      {showValue && <span title={value}>{short}</span>}
      <button
        type="button"
        className="inline-grid place-items-center rounded border-0 bg-transparent p-1 text-[var(--ui-muted)] hover:bg-[var(--ui-subtle)] hover:text-[var(--ui-link)]"
        onClick={copy}
        aria-label={`Copy ${label}`}
        title={`Copy ${label}`}
      >
        {status === 'copied' ? <Check size={14} /> : <Copy size={14} />}
      </button>
      <span
        className="font-[Inter,sans-serif] text-[11px] text-[var(--ui-success)]"
        aria-live="polite"
      >
        {status === 'copied' ? 'Copied' : status === 'error' ? 'Copy failed' : ''}
      </span>
    </span>
  );
}

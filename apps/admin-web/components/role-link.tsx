import Link from 'next/link';
import { CopyValue } from './copy-value';
export function RoleLink({ roleId, label }: { roleId: string; label?: string | null }) {
  const match =
    /^urn:openpc:role:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(roleId);
  const fallback = roleId.length > 24 ? `${roleId.slice(0, 10)}…${roleId.slice(-6)}` : roleId;
  return match ? (
    <span className="inline-flex max-w-full min-w-0 items-center gap-1">
      <Link
        href={`/roles/${match[1]}`}
        className="font-semibold text-[var(--blue)] min-w-0 truncate"
        title={label ?? roleId}
      >
        {label ?? fallback}
      </Link>
      <CopyValue value={roleId} label="role ID" showValue={false} />
    </span>
  ) : (
    <span title={label ?? roleId}>{label ?? roleId}</span>
  );
}

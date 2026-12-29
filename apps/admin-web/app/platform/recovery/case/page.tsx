import { PlatformRecoveryCase } from '../../../../components/platform-recovery-case';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{
    enrollment?: string;
    privacy?: string;
    recovery?: string;
    purpose?: string;
  }>;
}) {
  const initial = await searchParams;
  return <PlatformRecoveryCase initial={initial} />;
}

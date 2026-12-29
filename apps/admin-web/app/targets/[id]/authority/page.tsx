import { Gate } from '../../../../components/gate';
import { RuntimeAuthorityUnavailable } from '../../../../components/runtime-authority-unavailable';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <Gate>
      <RuntimeAuthorityUnavailable id={id} />
    </Gate>
  );
}

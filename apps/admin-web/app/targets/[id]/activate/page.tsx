import { Gate } from '../../../../components/gate';
import { RuntimeActivationMaker } from '../../../../components/runtime-activation-maker';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <Gate>
      <RuntimeActivationMaker id={id} />
    </Gate>
  );
}

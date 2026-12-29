import { Gate } from '../../../../../components/gate';
import { PolicyAuthoring } from '../../../../../components/policy-authoring';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <Gate>
      <PolicyAuthoring id={id} />
    </Gate>
  );
}

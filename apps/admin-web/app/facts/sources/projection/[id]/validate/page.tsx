import { Gate } from '../../../../../../components/gate';
import { ProjectionSetupMaker } from '../../../../../../components/projection-setup-maker';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <Gate>
      <ProjectionSetupMaker kind="projection-validation" id={id} />
    </Gate>
  );
}

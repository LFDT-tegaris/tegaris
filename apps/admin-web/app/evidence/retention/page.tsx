import { Gate } from '../../../components/gate';
import { EvidenceControls } from '../../../components/evidence-controls';

export default function Page() {
  return (
    <Gate>
      <EvidenceControls kind="retention" />
    </Gate>
  );
}

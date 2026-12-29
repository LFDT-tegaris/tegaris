import { Gate } from '../../../components/gate';
import { Catalogue } from '../../../components/catalogue';
export default function Page() {
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Policy versions</h1>
          <p>Inspect composed policy versions in the current workspace.</p>
        </div>
      </div>
      <Gate>
        <Catalogue kind="events" />
      </Gate>
    </>
  );
}

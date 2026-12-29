import { Info } from './info';

type Input = {
  name?: string;
  type: string;
  indexed?: boolean;
  topicIndex?: number | null;
  hashed?: boolean;
};

export function ContractInputDetails({
  inputs,
  event = false,
}: {
  inputs: readonly Input[];
  event?: boolean;
}) {
  return (
    <>
      <strong className="flex items-center gap-2">
        Inputs{' '}
        {event && (
          <Info
            label="indexed inputs"
            text="Indexed inputs are stored in log topics and can be used for filtering. Some indexed values are stored as hashes."
          />
        )}
      </strong>
      {inputs.length ? (
        <dl className="mt-[14px] rounded-md bg-[var(--ui-subtle)] px-[14px] py-3 text-xs text-[var(--ui-muted)] [&>div]:grid [&>div]:grid-cols-[130px_120px_1fr] [&>div]:gap-[10px] [&>div]:p-1 [&_dd]:m-0">
          <div
            className="mb-[5px] border-b border-[var(--ui-border)] font-semibold text-[var(--ui-muted)]"
            aria-hidden="true"
          >
            <dt>Name</dt>
            <dd>Type</dd>
            {event && <dd>Location</dd>}
          </div>
          {inputs.map((input, index) => (
            <div key={index}>
              <dt>{input.name || `Input ${index + 1}`}</dt>
              <dd>{input.type}</dd>
              {event && (
                <dd>
                  {input.indexed ? (
                    <>
                      <span className="mr-[5px] inline-block rounded bg-[var(--ui-subtle)] px-1.5 py-0.5 text-[11px] font-semibold text-[var(--ui-link)]">
                        Indexed
                      </span>{' '}
                      Topic {input.topicIndex}
                      {input.hashed && (
                        <span className="ml-[5px] inline-block rounded bg-[var(--ui-subtle)] px-1.5 py-0.5 text-[11px] font-semibold text-[var(--ui-link)]">
                          Hashed
                        </span>
                      )}
                    </>
                  ) : (
                    'Event data'
                  )}
                </dd>
              )}
            </div>
          ))}
        </dl>
      ) : (
        <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">No parameters</p>
      )}
    </>
  );
}

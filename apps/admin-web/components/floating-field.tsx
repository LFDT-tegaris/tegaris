'use client';
import { useId, type ComponentProps } from 'react';
import { Field, Input, Textarea } from '@chakra-ui/react';
const control =
  'peer block h-[56px] w-full min-w-0 rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] px-3 pt-5 pb-1.5 text-sm text-[var(--ui-text)] outline-offset-2 placeholder:opacity-0 focus:placeholder:opacity-100 focus-visible:outline-2 focus-visible:outline-[var(--ui-link)] disabled:cursor-not-allowed disabled:opacity-60 aria-invalid:border-[var(--ui-error)]';
const labelStyle =
  'pointer-events-none absolute top-1.5 right-7 left-3 truncate text-xs leading-4 text-[var(--ui-muted)] transition-[top,translate,transform,font-size,color] duration-150 ease-out peer-focus:text-[var(--ui-link)] motion-reduce:transition-none';
export function FloatingInput({
  label,
  required,
  ...props
}: { label: string } & Omit<ComponentProps<'input'>, 'size'>) {
  const id = useId();
  return (
    <Field.Root className="relative my-4 min-w-0" required={required}>
      <Input
        {...props}
        id={id}
        required={required}
        aria-label={label}
        placeholder={props.placeholder ?? ' '}
        className={control}
      />
      <Field.Label
        htmlFor={id}
        className={`${labelStyle} peer-placeholder-shown:top-1/2 peer-placeholder-shown:-translate-y-1/2 peer-placeholder-shown:text-sm peer-focus:top-1.5 peer-focus:translate-y-0 peer-focus:text-xs`}
      >
        {label}
        {required && (
          <span aria-hidden="true" className="text-[var(--ui-error)]">
            {' '}
            *
          </span>
        )}
      </Field.Label>
    </Field.Root>
  );
}
export function FloatingTextarea({
  label,
  required,
  ...props
}: { label: string } & ComponentProps<'textarea'>) {
  const id = useId();
  return (
    <Field.Root className="relative my-4 min-w-0" required={required}>
      <Textarea
        {...props}
        id={id}
        required={required}
        aria-label={label}
        placeholder={props.placeholder ?? ' '}
        className="peer block min-h-[112px] w-full min-w-0 rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] px-3 pt-6 pb-2 text-sm text-[var(--ui-text)] outline-offset-2 placeholder:opacity-0 focus:placeholder:opacity-100 focus-visible:outline-2 focus-visible:outline-[var(--ui-link)] disabled:cursor-not-allowed disabled:opacity-60 aria-invalid:border-[var(--ui-error)]"
      />
      <Field.Label
        htmlFor={id}
        className={`${labelStyle} peer-placeholder-shown:top-4 peer-placeholder-shown:text-sm peer-focus:top-1.5 peer-focus:text-xs`}
      >
        {label}
        {required && (
          <span aria-hidden="true" className="text-[var(--ui-error)]">
            {' '}
            *
          </span>
        )}
      </Field.Label>
    </Field.Root>
  );
}

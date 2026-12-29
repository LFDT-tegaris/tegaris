'use client';
import { useId, type ComponentPropsWithRef, type CSSProperties, type ReactNode } from 'react';
import styles from './floating-field.module.css';

export type FloatingFieldStyle = CSSProperties & { '--field-height'?: string };
type FieldOptions = {
  label: string;
  wrapperClassName?: string;
  labelClassName?: string;
  fieldStyle?: FloatingFieldStyle;
};

/** Existing picker triggers can reuse the frame without replacing their behavior. */
export const floatingControlClassName = styles.control;
export const floatingTriggerClassName = `${styles.control} ${styles.trigger}`;

export function FloatingField({
  label,
  htmlFor,
  required = false,
  filled = false,
  disabled = false,
  className = '',
  labelClassName = '',
  style,
  children,
}: {
  label: string;
  htmlFor: string;
  required?: boolean;
  filled?: boolean;
  disabled?: boolean;
  className?: string;
  labelClassName?: string;
  style?: FloatingFieldStyle;
  children: ReactNode;
}) {
  return (
    <div
      className={`${styles.field} ${className}`}
      style={style}
      data-filled={filled || undefined}
      data-disabled={disabled || undefined}
    >
      {children}
      <label htmlFor={htmlFor} className={`${styles.label} ${labelClassName}`}>
        {label}
        {required ? (
          <span aria-hidden="true" className={styles.required}>
            {' '}
            *
          </span>
        ) : null}
      </label>
      {required ? (
        <span className="sr-only" id={`${htmlFor}-required`}>
          Required field
        </span>
      ) : null}
    </div>
  );
}

/** Native props/ref pass through. Use fieldStyle --field-height or native style for dimensions. */
export function FloatingInput({
  label,
  wrapperClassName,
  labelClassName,
  fieldStyle,
  className = '',
  id,
  ...props
}: FieldOptions & ComponentPropsWithRef<'input'>) {
  const generatedId = useId(),
    inputId = id ?? generatedId;
  return (
    <FloatingField
      label={label}
      htmlFor={inputId}
      required={props.required}
      className={wrapperClassName}
      labelClassName={labelClassName}
      style={fieldStyle}
    >
      <input
        {...props}
        id={inputId}
        aria-label={props['aria-label'] ?? label}
        placeholder={props.placeholder ?? ' '}
        className={`${styles.control} ${className}`}
      />
    </FloatingField>
  );
}

export function FloatingTextarea({
  label,
  wrapperClassName,
  labelClassName,
  fieldStyle,
  className = '',
  id,
  ...props
}: FieldOptions & ComponentPropsWithRef<'textarea'>) {
  const generatedId = useId(),
    inputId = id ?? generatedId;
  return (
    <FloatingField
      label={label}
      htmlFor={inputId}
      required={props.required}
      className={wrapperClassName}
      labelClassName={labelClassName}
      style={fieldStyle}
    >
      <textarea
        {...props}
        id={inputId}
        aria-label={props['aria-label'] ?? label}
        placeholder={props.placeholder ?? ' '}
        className={`${styles.control} ${styles.textarea} ${className}`}
      />
    </FloatingField>
  );
}

export function FloatingSelect({
  label,
  wrapperClassName,
  labelClassName,
  fieldStyle,
  className = '',
  id,
  ...props
}: FieldOptions & ComponentPropsWithRef<'select'>) {
  const generatedId = useId(),
    inputId = id ?? generatedId;
  return (
    <FloatingField
      label={label}
      htmlFor={inputId}
      required={props.required}
      filled
      className={wrapperClassName}
      labelClassName={labelClassName}
      style={fieldStyle}
    >
      <select
        {...props}
        id={inputId}
        aria-label={props['aria-label'] ?? label}
        className={`${styles.control} ${className}`}
      />
    </FloatingField>
  );
}

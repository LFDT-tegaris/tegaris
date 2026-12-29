import Image from 'next/image';

/** The supplied logo variants use text-color names; icon variants use background names. */
export function BrandMark({ iconOnly = false }: { iconOnly?: boolean }) {
  const base = `${process.env.NEXT_PUBLIC_BASE_PATH ?? ''}/brand/`;
  const light = iconOnly ? 'tegaris-icon-light.svg' : 'tegaris-logo-dark.svg';
  const dark = iconOnly ? 'tegaris-icon-dark.svg' : 'tegaris-logo-light.svg';
  const width = iconOnly ? 34 : 160;
  const height = iconOnly ? 34 : 35;
  return (
    <span className="inline-flex shrink-0 items-center">
      <Image
        src={`${base}${light}`}
        alt="Tegaris"
        width={width}
        height={height}
        className="block [.dark_&]:hidden"
        unoptimized
      />
      <Image
        src={`${base}${dark}`}
        alt="Tegaris"
        width={width}
        height={height}
        className="hidden [.dark_&]:block"
        unoptimized
      />
    </span>
  );
}

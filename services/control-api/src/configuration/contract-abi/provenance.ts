/** ABI provenance belongs to Contract Configuration, including local UI uploads. */
export const abiProvenanceSources = [
  'AUTHENTICATED_REGISTRY',
  'SOURCE_REPOSITORY',
  'LOCAL_FIXTURE',
  'LOCAL_UPLOAD',
] as const;
export type AbiProvenanceSource = (typeof abiProvenanceSources)[number];

/** Bounded original UTF-8 source, retained by the governed mutation candidate. */
export const MAX_ABI_SOURCE_BYTES = 1024 * 1024;
export const MAX_ABI_SOURCE_BASE64_BYTES = 4 * Math.ceil(MAX_ABI_SOURCE_BYTES / 3);

export function abiSourceLabel(locator: string | null | undefined): string {
  if (!locator) return 'Imported ABI';
  let path = locator.split(/[?#]/u)[0]!;
  try {
    path = new URL(locator).pathname;
  } catch {
    /* Local upload or retained source label. */
  }
  let name = path.split(/[\\/]/u).filter(Boolean).at(-1) ?? '';
  try {
    name = decodeURIComponent(name);
  } catch {
    /* Preserve an ordinary literal filename. */
  }
  return (
    name
      // eslint-disable-next-line no-control-regex -- ABI filenames can contain controls from either a URL or an uploaded name.
      .replace(/[\u0000-\u001f\u007f]/gu, ' ')
      .trim()
      .slice(0, 256) || 'Imported ABI'
  );
}

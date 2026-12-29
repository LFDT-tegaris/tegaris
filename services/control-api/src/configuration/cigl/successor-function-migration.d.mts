export interface AppliedControlMigration {
  readonly path: string;
  readonly sha256: string;
}
export interface FunctionMigrationTarget {
  readonly latest: string;
  readonly expected: string;
  readonly source: string;
  readonly journal: { readonly entries: readonly { readonly idx: number; readonly tag: string }[] };
  readonly applied: readonly AppliedControlMigration[];
}
export function renderCiglConfigurationTransitionFunctions(activationSql: string): string;
export function renderCiglSuccessorFunctions(activationSql: string, retrySql: string): string;
export function renderRuntimeRestoredRetryMigration(customSql: string, retrySql: string): string;
export function assertNewCiglFunctionMigration(target: FunctionMigrationTarget): void;
export function publishNewCiglFunctionMigration(
  directory: URL,
  latest: string,
  source: string,
  expected: string,
  migrationSql: string,
): Promise<void>;

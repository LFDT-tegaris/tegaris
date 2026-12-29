export function renderDeploymentBaseMigration(ddl: string): string;
export function assertDeploymentMigrationPredecessor(value: {
  journal: { entries: readonly { idx: number; tag: string }[] };
  history: readonly { path: string }[];
  expected: string;
}): void;

export function renderDeploymentLifetimeMigration(ddl: string): string;

export function renderDeploymentHandoffV1Migration(ddl: string): string;

export function renderDeploymentFactoryConstructorMigration(ddl: string): string;
export function renderDeploymentNoStartMigration(ddl: string): string;
export function renderDeploymentNoStartIdentityMigration(ddl: string): string;

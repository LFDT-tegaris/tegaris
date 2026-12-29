import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export function coreCommand(command: string, value: unknown): Record<string, unknown> {
  const executable =
    process.env.OPENPC_POLICY_CORE_BIN ??
    fileURLToPath(new URL('../../../../target/debug/openpc-policy-evaluator', import.meta.url));
  return JSON.parse(
    execFileSync(executable, [], {
      encoding: 'utf8',
      input: JSON.stringify({ command, value }),
      timeout: 10_000,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
    }),
  ) as Record<string, unknown>;
}

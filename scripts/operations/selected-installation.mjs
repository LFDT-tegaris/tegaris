import { readFileSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { resolveInstallation } from './installation-context.mjs';

// Opt in explicitly. An invalid selection must never fall back to the original stack.
const selected = process.env.OPENPC_VERIFICATION_INSTALLATION_PROFILE;
let installation;
if (selected) {
  if (
    !isAbsolute(selected) ||
    resolve(selected) !== selected ||
    realpathSync(selected) !== selected ||
    !statSync(selected).isFile()
  )
    throw Error('Installation profile must be a canonical file');
  installation = resolveInstallation(JSON.parse(readFileSync(selected, 'utf8')));
}
export { installation as selectedInstallation };

import { build } from 'esbuild';
import { createRequire } from 'node:module';
import { projectRoot } from './config.mjs';

const require = createRequire(import.meta.url);
/** Bundle selected canonical source exports, never the historical temporary copies. */
export async function sourceExports(path, exports) {
  if (
    !/^[a-zA-Z0-9_./-]+\.ts$/u.test(path) ||
    exports.some((name) => !/^[a-zA-Z][a-zA-Z0-9_]*$/u.test(name))
  )
    throw new Error('Invalid source export selection');
  const built = await build({
    stdin: {
      contents: `export {${exports.join(',')}} from './${path}';`,
      sourcefile: 'ptv-source-selection.ts',
      resolveDir: projectRoot,
    },
    bundle: true,
    platform: 'node',
    format: 'esm',
    alias: { zod: require.resolve('zod') },
    write: false,
    logLevel: 'silent',
  });
  return import(
    `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text).toString('base64')}`
  );
}

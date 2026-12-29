import { mkdir, readFile, open, rename } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { config, projectRoot } from './config.mjs';
export const temporaryRoot = resolve(projectRoot, config.paths.temporary);
export async function readJson(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}
export async function privateJson(path, value) {
  if (!resolve(path).startsWith(`${temporaryRoot}/`))
    throw Error('State outside normal-events temporary root');
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${randomUUID()}.pending`;
  const file = await open(temporary, 'wx', 0o600);
  try {
    await file.writeFile(JSON.stringify(value, null, 2) + '\n');
    await file.sync();
  } finally {
    await file.close();
  }
  await rename(temporary, path);
  const directory = await open(dirname(path), 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

/** Exclusive first-write custody; an existing intent/receipt is never replaced. */
export async function privateJsonOnce(path, value) {
  if (!resolve(path).startsWith(`${temporaryRoot}/`))
    throw Error('State outside normal-events temporary root');
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const file = await open(path, 'wx', 0o600);
  try {
    await file.writeFile(JSON.stringify(value, null, 2) + '\n');
    await file.sync();
  } finally {
    await file.close();
  }
  const directory = await open(dirname(path), 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

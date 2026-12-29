import { expect, it } from 'vitest';
import { boundedReadMap } from './bounded-read-map.js';

it('bounds work, preserves order and settles concurrent reads on error', async () => {
  let active = 0,
    maximum = 0;
  const seen: number[] = [];
  await expect(
    boundedReadMap([0, 1, 2, 3], async (value) => {
      active++;
      maximum = Math.max(maximum, active);
      await new Promise((resolve) => setTimeout(resolve, value === 0 ? 5 : 1));
      seen.push(value);
      active--;
      if (value === 2) throw new Error('denied');
      return value;
    }),
  ).rejects.toThrow('denied');
  expect(maximum).toBe(2);
  expect(active).toBe(0);
  expect(seen).toContain(3);
  expect(await boundedReadMap([0, 1], async (value) => value)).toEqual([0, 1]);
});

import type { PoolClient } from 'pg';

export async function readSimulationClock(client: PoolClient): Promise<number> {
  const result = await client.query<{ now: string }>(
    `select floor(extract(epoch from clock_timestamp())*1000)::text as now`,
  );
  const now = Number(result.rows[0]?.now);
  if (!Number.isSafeInteger(now) || now <= 0) throw new Error('Simulation clock unavailable');
  return now;
}

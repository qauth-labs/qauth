import type { FastifyInstance } from 'fastify';
import { vi } from 'vitest';

/**
 * Run `calls` and answer, for each destination check they make, whether no
 * transaction of the server's database stood open and idle while it ran. A
 * check gives one a job is ending two seconds first.
 */
export async function destinationChecksOf(
  app: Pick<FastifyInstance, 'egress' | 'dbPool'>,
  calls: () => Promise<void>
): Promise<boolean[]> {
  const checks: boolean[] = [];
  const spy = vi
    .spyOn(app.egress, 'validateDestination')
    .mockImplementation(async (url) => {
      let free = true;
      try {
        await vi.waitFor(async () => {
          const { rows } = await app.dbPool.query<{ open: number }>(
            `SELECT count(*)::int AS open FROM pg_stat_activity
            WHERE datname = current_database() AND state = 'idle in transaction'`
          );
          if (rows[0]?.open !== 0) throw new Error('a transaction waits');
        }, 2000);
      } catch {
        free = false;
      }
      checks.push(free);
      const { href, hostname } = new URL(url);
      return {
        url: href,
        host: hostname,
        port: 443,
        addresses: ['93.184.215.14'],
      };
    });
  try {
    await calls();
  } finally {
    spy.mockRestore();
  }
  return checks;
}

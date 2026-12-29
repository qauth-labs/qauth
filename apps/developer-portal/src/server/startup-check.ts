import type { ClientRowCheck, PortalAuth } from './portal-auth';

/** How long the server waits for a realm it cannot reach yet, in milliseconds. */
export const STARTUP_CHECK_WINDOW_MS = 60_000;

/** How long it waits between two checks, in milliseconds. */
export const STARTUP_CHECK_INTERVAL_MS = 2_000;

export interface AwaitClientRowOptions {
  readonly windowMs?: number;
  readonly intervalMs?: number;
  /** The clock, in milliseconds. Default `Date.now`. */
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
}

/**
 * The start-up check of the system client's row (#710, ADR-017 F0), asked
 * until it has an answer: a realm that cannot be reached yet (the auth server
 * still starting) is asked again every {@link STARTUP_CHECK_INTERVAL_MS} for
 * {@link STARTUP_CHECK_WINDOW_MS}. An `ok` or a `refused` answer ends it at
 * once; the last `unavailable` one ends it when the window does, and the
 * server does not start.
 */
export async function awaitClientRow(
  auth: Pick<PortalAuth, 'checkClientRow'>,
  options: AwaitClientRowOptions = {}
): Promise<ClientRowCheck> {
  const windowMs = options.windowMs ?? STARTUP_CHECK_WINDOW_MS;
  const intervalMs = options.intervalMs ?? STARTUP_CHECK_INTERVAL_MS;
  const now = options.now ?? Date.now;
  const sleep =
    options.sleep ??
    ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const deadline = now() + windowMs;
  for (;;) {
    const check = await auth.checkClientRow();
    if (check.status !== 'unavailable' || now() + intervalMs > deadline)
      return check;
    await sleep(intervalMs);
  }
}

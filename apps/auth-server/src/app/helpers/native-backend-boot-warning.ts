import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

/**
 * How a boot names the `native_backend` clients that deviate from a rule of
 * ADR-017 (#664, #716): the read, bounded in time and in number, and the lines
 * it logs. `pkce-waiver-warning.ts` and `dpop-binding-warning.ts` each give it
 * their rule, and `authority-tree-boot-warning.ts` reads through it too.
 *
 * The read is one query, not waited for past
 * {@link NATIVE_BACKEND_WARNING_WAIT_MS} (Fastify bounds an `onReady` hook at
 * 10 s; a migration's lock of `oauth_clients` must not hold the boot). It never
 * refuses the boot: a read that fails or is not waited for is logged and the
 * server serves on.
 */

/** How long the boot waits for the read at most. */
export const NATIVE_BACKEND_WARNING_WAIT_MS = 3_000;

/** How many clients the boot names one by one; more are said to exist. */
export const NATIVE_BACKEND_CLIENTS_NAMED = 50;

/** A client a boot warning reads: what names it, and what its profile resolves from. */
export type NativeBackendClient = Awaited<
  ReturnType<
    FastifyInstance['repositories']['oauthClients']['findPkceWaivingClients']
  >
>[number];

/** What a boot warning looks for, and how it says it. */
export interface NativeBackendWarning {
  /** Read the clients the rule may apply to, at most `limit` of them. */
  readonly read: (limit: number) => Promise<NativeBackendClient[]>;
  /** Whether a client that was read deviates: a profile that does not resolve does not. */
  readonly applies: (client: NativeBackendClient) => boolean;
  /** The line that names one client. */
  readonly warning: (realmName: string, clientId: string) => string;
  /** What the clients have in common, after "which clients", such as `have pkce_required false`. */
  readonly which: string;
}

const NOT_WAITED_FOR = Symbol('not waited for');

/**
 * The list `read` answers, or undefined when it fails, answers no list or
 * takes longer than {@link NATIVE_BACKEND_WARNING_WAIT_MS}: the first and the
 * last are logged, naming the clients the boot looked for as `which` says it.
 */
export async function readAtBoot<Row>(
  read: () => Promise<Row[]>,
  which: string,
  log: Pick<FastifyBaseLogger, 'warn'>
): Promise<Row[] | undefined> {
  const reading = Promise.resolve().then(read);
  // A read the boot stopped waiting for may still fail later, unheard.
  reading.catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const waited = new Promise<typeof NOT_WAITED_FOR>((resolve) => {
    timer = setTimeout(
      () => resolve(NOT_WAITED_FOR),
      NATIVE_BACKEND_WARNING_WAIT_MS
    );
  });
  let found;
  try {
    found = await Promise.race([reading, waited]);
  } catch (error) {
    log.warn(
      { error: error instanceof Error ? error.name : 'unknown' },
      `could not check at boot which clients ${which}`
    );
    return undefined;
  } finally {
    clearTimeout(timer);
  }
  if (found === NOT_WAITED_FOR) {
    log.warn(
      { waitedMs: NATIVE_BACKEND_WARNING_WAIT_MS },
      `the boot's check of which clients ${which} did not finish within ${NATIVE_BACKEND_WARNING_WAIT_MS} ms`
    );
    return undefined;
  }
  // Only a list is read: anything else is no answer, and the boot goes on.
  return Array.isArray(found) ? found : undefined;
}

/** Name every client `warning` applies to, as warnings on `log`. */
export async function logNativeBackendClients(
  { read, applies, warning, which }: NativeBackendWarning,
  log: Pick<FastifyBaseLogger, 'warn'>
): Promise<void> {
  // One more than is named, to know whether there are more.
  const found = await readAtBoot(
    () => read(NATIVE_BACKEND_CLIENTS_NAMED + 1),
    which,
    log
  );
  if (found === undefined) return;
  for (const client of found
    .filter(applies)
    .slice(0, NATIVE_BACKEND_CLIENTS_NAMED)) {
    log.warn(
      { realm: client.realmName, clientId: client.clientId },
      warning(client.realmName, client.clientId)
    );
  }
  if (found.length > NATIVE_BACKEND_CLIENTS_NAMED) {
    log.warn(
      { named: NATIVE_BACKEND_CLIENTS_NAMED },
      `more clients ${which} than the ${NATIVE_BACKEND_CLIENTS_NAMED} the boot read and named`
    );
  }
}

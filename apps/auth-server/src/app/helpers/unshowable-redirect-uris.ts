import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

/**
 * The boot's warning about clients whose redirect URIs the consent screen
 * cannot show (#914), or whose query carries an authorization response
 * parameter (#929).
 *
 * Since #593 the consent screen always says where the authorization code
 * goes, and refuses a redirect URI it cannot describe (`redirectTarget` in
 * shared-validation) with `invalid_request`; every registration path refuses
 * one too. A client stored before that with such a URI breaks after the
 * upgrade with nothing said: a CIMD client at its document's next fetch, a
 * seed manifest that names it is refused whole, and any other client's new
 * users meet the 400. So each boot names them, once per client, with the
 * command that lists them all and says how to replace each URI.
 *
 * Since #929 every registration path also refuses a redirect URI whose query
 * carries a parameter of the authorization response (OAuth 2.1,
 * draft-ietf-oauth-v2-1@17 §2.3). The screen still shows such a URI, but a
 * CIMD client stored with one breaks at its document's next fetch and a seed
 * manifest that names it is refused whole, so the same scan names those
 * clients too, with a warning of their own.
 *
 * The scan reads no page after {@link UNSHOWABLE_REDIRECT_URI_SCAN_BUDGET_MS},
 * so a large client table never holds the boot (Fastify bounds an `onReady`
 * hook at 10 s), and then says the list is incomplete. A page that waits,
 * such as on a migration's lock of `oauth_clients`, is not waited for past
 * {@link UNSHOWABLE_REDIRECT_URI_WAIT_MS}. It never refuses the boot: a scan
 * that fails or is not waited for is logged and the server serves on.
 */

/** The command that lists every such client, with the fix for each. */
export const UNSHOWABLE_REDIRECT_URI_COMMAND =
  'pnpm nx run infra-db:db:list-unshowable-redirect-uris';

/** How long the boot spends reading clients. */
export const UNSHOWABLE_REDIRECT_URI_SCAN_BUDGET_MS = 2_000;

/**
 * How long the boot waits for the scan at most: its budget, and a second
 * for the page in flight when the budget runs out.
 */
export const UNSHOWABLE_REDIRECT_URI_WAIT_MS =
  UNSHOWABLE_REDIRECT_URI_SCAN_BUDGET_MS + 1_000;

/** How many clients the boot names one by one; the rest are counted. */
export const UNSHOWABLE_REDIRECT_URI_CLIENTS_NAMED = 20;

/** What {@link logUnshowableRedirectUris} reads through. */
export interface UnshowableRedirectUriWarningDependencies {
  readonly clients: Pick<
    FastifyInstance['repositories']['oauthClients'],
    'findUnshowableRedirectUris'
  >;
  readonly log: Pick<FastifyBaseLogger, 'warn'>;
  /** The clock the scan's deadline is set from; `Date.now` unless given. */
  readonly now?: () => number;
}

/**
 * Logged for each client the boot names. The client id and realm name are
 * quoted as JSON strings: a row written by hand may carry C0 control
 * characters (ESC included), which a log read in a terminal must not receive
 * raw. JSON escapes those, not C1 or bidirectional characters.
 */
export function unshowableRedirectUriWarning(
  realmName: string,
  clientId: string
): string {
  return (
    `the client ${JSON.stringify(clientId)} of the realm ${JSON.stringify(realmName)} has a redirect URI the consent screen cannot show, ` +
    `which the screen refuses with invalid_request (#593); \`${UNSHOWABLE_REDIRECT_URI_COMMAND}\` lists every such client and how to replace its URIs`
  );
}

/**
 * Logged for a client the boot names whose every listed redirect URI the
 * screen can show, but whose query carries an authorization response
 * parameter (#929). Quoted as {@link unshowableRedirectUriWarning} quotes.
 */
export function responseParameterRedirectUriWarning(
  realmName: string,
  clientId: string
): string {
  return (
    `the client ${JSON.stringify(clientId)} of the realm ${JSON.stringify(realmName)} has a redirect URI whose query carries an authorization response parameter, ` +
    `which registration refuses and a CIMD client's next document fetch fails on (#929); \`${UNSHOWABLE_REDIRECT_URI_COMMAND}\` lists every such client and how to replace its URIs`
  );
}

const NOT_WAITED_FOR = Symbol('not waited for');

/**
 * Name every client with a redirect URI the consent screen cannot show, or
 * whose query carries an authorization response parameter, as warnings.
 */
export async function logUnshowableRedirectUris(
  deps: UnshowableRedirectUriWarningDependencies
): Promise<void> {
  const now = deps.now ?? Date.now;
  const scanning = deps.clients.findUnshowableRedirectUris({
    deadline: now() + UNSHOWABLE_REDIRECT_URI_SCAN_BUDGET_MS,
  });
  // A scan the boot stopped waiting for may still fail later, unheard.
  scanning.catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const waited = new Promise<typeof NOT_WAITED_FOR>((resolve) => {
    timer = setTimeout(
      () => resolve(NOT_WAITED_FOR),
      UNSHOWABLE_REDIRECT_URI_WAIT_MS
    );
  });
  let scan;
  try {
    scan = await Promise.race([scanning, waited]);
  } catch (error) {
    deps.log.warn(
      { error: error instanceof Error ? error.name : 'unknown' },
      `could not check the clients' redirect URIs at boot; \`${UNSHOWABLE_REDIRECT_URI_COMMAND}\` lists the clients with one the consent screen cannot show or whose query carries an authorization response parameter`
    );
    return;
  } finally {
    clearTimeout(timer);
  }
  if (scan === NOT_WAITED_FOR) {
    deps.log.warn(
      { waitedMs: UNSHOWABLE_REDIRECT_URI_WAIT_MS },
      `the boot's check of the clients' redirect URIs did not finish within ${UNSHOWABLE_REDIRECT_URI_WAIT_MS} ms; \`${UNSHOWABLE_REDIRECT_URI_COMMAND}\` checks every client`
    );
    return;
  }

  const named = scan.clients.slice(0, UNSHOWABLE_REDIRECT_URI_CLIENTS_NAMED);
  for (const client of named) {
    const warning = client.redirectUris.every(
      (entry) => entry.reason === 'response_parameter'
    )
      ? responseParameterRedirectUriWarning
      : unshowableRedirectUriWarning;
    deps.log.warn(
      {
        realm: client.realmName,
        realmId: client.realmId,
        clientId: client.clientId,
        registration: client.source,
        redirectUris: client.redirectUris,
      },
      warning(client.realmName, client.clientId)
    );
  }
  const more = scan.clients.length - named.length;
  if (more > 0) {
    deps.log.warn(
      { clients: scan.clients.length, named: named.length },
      `${more} more ${more === 1 ? 'client has' : 'clients have'} such a redirect URI; \`${UNSHOWABLE_REDIRECT_URI_COMMAND}\` lists them all`
    );
  }
  if (!scan.complete) {
    deps.log.warn(
      {
        scanned: scan.scanned,
        budgetMs: UNSHOWABLE_REDIRECT_URI_SCAN_BUDGET_MS,
      },
      `the boot's check of the clients' redirect URIs stopped after ${scan.scanned} clients; \`${UNSHOWABLE_REDIRECT_URI_COMMAND}\` checks every client`
    );
  }
}

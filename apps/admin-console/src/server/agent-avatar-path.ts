/**
 * Where an agent's picture is on the console's own origin (#1730): under the agent's page, which
 * loads it there (the console's policy allows `img-src 'self'` alone). The request handler answers
 * it (`agents.ts`). Plain names, which the page's code takes too.
 */

/** An agent's picture: `/agents/<uuid>/avatar`. */
const AVATAR_PATH =
  /^\/agents\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/avatar$/i;

/** The agent id a picture's path names, lowercased, or `undefined` for any other path. */
export function agentOfAvatarPath(pathname: string): string | undefined {
  return AVATAR_PATH.exec(pathname)?.[1]?.toLowerCase();
}

/**
 * The address of an agent's picture: the agent, the SHA-256 of the stored PNG, so a new one is a
 * new address, and the realm when it is not the console's own.
 */
export function agentAvatarHref(
  agentId: string,
  sha256: string,
  realmId?: string
): string {
  const query = new URLSearchParams({
    v: sha256,
    ...(realmId === undefined ? {} : { realm: realmId }),
  });
  return `/agents/${encodeURIComponent(agentId)}/avatar?${query.toString()}`;
}

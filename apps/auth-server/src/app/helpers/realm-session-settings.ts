/** What a realm-wide sign-out takes of the deployment's settings. */
export interface RealmSignOutSettings {
  /** `SESSION_LAST_SEEN_INTERVAL`, in seconds: how often a session's last use is written. */
  readonly lastSeenIntervalSeconds: number;
}

/**
 * The deployment's session settings the admin API lists a realm's sessions and
 * signs a realm out by (#1510).
 */
export interface RealmSessionSettings extends RealmSignOutSettings {
  /** `SESSION_COOKIE_TTL`, in seconds: a session's lifespan where its realm sets none. */
  readonly defaultMaxLifespanSeconds: number;
}

/**
 * The `last_seen_at` a session counts as used since `activeSince` from. It is
 * written at most once per interval, so a session used at that time may be
 * stored as seen up to one interval earlier: those count as used since too, as
 * the session service counts them.
 */
export function seenSinceOf(
  activeSince: number | null,
  { lastSeenIntervalSeconds }: RealmSignOutSettings
): number | null {
  return activeSince === null
    ? null
    : activeSince - lastSeenIntervalSeconds * 1000;
}

/** The settings of this process, which every node of the deployment shares (#499). */
export async function realmSessionSettings(): Promise<RealmSessionSettings> {
  // Read when a call needs them, not when the module loads: the operation
  // registry imports this module, and the environment is read and checked at
  // import.
  const { env } = await import('../../config/env');
  return {
    defaultMaxLifespanSeconds: env.SESSION_COOKIE_TTL,
    lastSeenIntervalSeconds: env.SESSION_LAST_SEEN_INTERVAL,
  };
}

/**
 * What the client access panels show and what their actions answer (#606, #625, #701). Each
 * surface brings its own data and calls: the developer portal its server functions, the admin
 * console the admin API through its step-up function. The panels know neither.
 */

/** A time as the surface holds it: milliseconds since the epoch, or an RFC 3339 string. */
export type ClientAccessTime = number | string;

/** One secret of a client: its label and times, never its value. */
export interface ClientSecretRow {
  readonly id: string;
  readonly label: string;
  readonly createdAt: ClientAccessTime;
  /** When it last authenticated the client; `null` when it never has. */
  readonly lastUsedAt: ClientAccessTime | null;
}

/** A user as a client's sessions and refresh tokens name them: an opaque id, and a name when shared. */
export interface ClientAccessUser {
  readonly id: string;
  readonly displayName: string | null;
}

/** One session signed in to the client. */
export interface ClientSessionRow {
  readonly sessionId: string;
  readonly user: ClientAccessUser;
  readonly signedInAt: ClientAccessTime;
  /** When the session first signed the user in to this client. */
  readonly firstSeenAt: ClientAccessTime;
  readonly expiresAt: ClientAccessTime | null;
}

/** One refresh family of the client: a grant it can still refresh. */
export interface ClientRefreshFamilyRow {
  readonly familyId: string;
  readonly user: ClientAccessUser;
  readonly scopes: readonly string[];
  readonly createdAt: ClientAccessTime;
  readonly lastUsedAt: ClientAccessTime | null;
  readonly expiresAt: ClientAccessTime | null;
}

/** What a revocation of all the client's access did. */
export interface ClientAccessRevocationResult {
  readonly revokedRefreshTokens: number;
  readonly endedSessions: number;
}

/**
 * What an action answers. A failure with a message is shown where the action was asked; one
 * without is shown elsewhere, or by nobody: a lapsed sign-in the surface sends to its sign-in, or
 * a change the surface's own review refused or that its admin left. `changed` says the lists no
 * longer hold what they show, so the panel asks for them again.
 */
export type ClientAccessOutcome<Value = undefined> =
  | { readonly ok: true; readonly value: Value }
  | {
      readonly ok: false;
      readonly message?: string;
      readonly changed?: boolean;
    };

/** A list the surface loads: in flight, shown, or failed. */
export type ClientAccessList<Item> =
  | { readonly status: 'loading' }
  | {
      readonly status: 'ready';
      readonly items: readonly Item[];
      readonly nextCursor: string | null;
      /** A next page is loading. */
      readonly more?: boolean;
      /** Why the last next page failed: the rows already shown stay. */
      readonly moreError?: string;
    }
  | { readonly status: 'error'; readonly message: string };

/**
 * The auth server's rules for a client secret's label (#606), which a panel checks before it
 * calls: 1 to 64 characters once trimmed.
 */
export const CLIENT_SECRET_LABEL_MAX = 64;

/**
 * Control and invisible formatting characters (Unicode Cc and Cf, such as a bidirectional
 * override), which a label may not hold: one would make the label read otherwise than it is
 * stored.
 */
export const CLIENT_SECRET_LABEL_REFUSED = /[\p{Cc}\p{Cf}]/u;

/** How many secrets a client holds at most: the old one and the new one (ADR-020 Appendix). */
export const CLIENT_SECRETS_MAX = 2;

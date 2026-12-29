/**
 * What the add-app wizard asks first (#603, ADR-020 §3 and §5 criterion 9): what the person is
 * building. Each answer sets the client's defaults: whether it is public or confidential, how it
 * authenticates at the token endpoint, the form of its redirect URIs, PKCE and DPoP.
 *
 * Plain data, no React, so both consoles and their tests read the same table.
 */

/** The answers to "What are you building?", in the order the wizard shows them. */
export const APP_TYPES = [
  'web',
  'spa',
  'native',
  'mcp-server',
  'agent',
  'machine',
] as const;

export type AppType = (typeof APP_TYPES)[number];

/** A client's deployment environment (ADR-008), laxest first. */
export const CLIENT_ENVIRONMENTS = [
  'development',
  'staging',
  'production',
] as const;

export type ClientEnvironment = (typeof CLIENT_ENVIRONMENTS)[number];

/** How a client authenticates at the token endpoint. */
export type TokenEndpointAuthMethod =
  | 'none'
  | 'client_secret_basic'
  | 'client_secret_post'
  | 'private_key_jwt';

/** The grants the wizard gives a client. */
export type WizardGrantType =
  | 'authorization_code'
  | 'refresh_token'
  | 'client_credentials'
  | 'urn:ietf:params:oauth:grant-type:token-exchange';

/** The RFC 8693 token exchange grant: an agent acts for the user who signed in to it. */
export const TOKEN_EXCHANGE_GRANT =
  'urn:ietf:params:oauth:grant-type:token-exchange';

/**
 * The form a client's redirect URIs take:
 *
 * - `web`: an `https` URL of the app; a loopback `http` URL only for a development client (#603)
 *   (ADR-008).
 * - `native`: a private-use scheme (RFC 8252 §7.1, such as `com.example.app:/callback`), a
 *   loopback `http` URL (§7.3) or an `https` URL the app claims (§7.2). ADR-008 allows the
 *   loopback form in every environment, as PKCE backstops it.
 * - `none`: the client signs nobody in, so it has no redirect URI.
 */
export type RedirectForm = 'web' | 'native' | 'none';

/**
 * Whether the wizard binds the client's tokens to a key with DPoP (RFC 9449): `on` sets it,
 * `recommended` offers it switched off, `off` leaves it off.
 */
export type DpopDefault = 'on' | 'recommended' | 'off';

/** The client an answer makes. */
export interface ClientProfile {
  /** A public client holds no secret: it runs where a secret cannot be kept. */
  readonly kind: 'public' | 'confidential';
  /** The authentication methods offered, the default first. */
  readonly authMethods: readonly TokenEndpointAuthMethod[];
  readonly grantTypes: readonly WizardGrantType[];
  readonly redirectForm: RedirectForm;
  /** Whether the client signs users in with the authorization code flow, which takes PKCE (S256). */
  readonly pkce: boolean;
  readonly dpop: DpopDefault;
  /** An agent client (ADR-007 §2): it acts for its users through token exchange. */
  readonly agent: boolean;
  /** The scopes the details step starts with. */
  readonly scopes: readonly string[];
  /** Whether the wizard says that a backend for frontend (BFF) is the recommended pattern. */
  readonly bffNote: boolean;
}

/**
 * What each answer makes. An MCP server is not a client: it is registered as a resource server
 * (DEV-03), so its answer makes none, and the wizard hands it on.
 */
export const APP_PROFILES: Readonly<Record<AppType, ClientProfile | null>> =
  Object.freeze({
    web: {
      kind: 'confidential',
      authMethods: [
        'client_secret_basic',
        'client_secret_post',
        'private_key_jwt',
      ],
      grantTypes: ['authorization_code', 'refresh_token'],
      redirectForm: 'web',
      pkce: true,
      dpop: 'off',
      agent: false,
      scopes: ['openid', 'profile', 'email'],
      bffNote: false,
    },
    spa: {
      kind: 'public',
      authMethods: ['none'],
      grantTypes: ['authorization_code', 'refresh_token'],
      redirectForm: 'web',
      pkce: true,
      dpop: 'recommended',
      agent: false,
      scopes: ['openid', 'profile', 'email'],
      bffNote: true,
    },
    native: {
      kind: 'public',
      authMethods: ['none'],
      grantTypes: ['authorization_code', 'refresh_token'],
      redirectForm: 'native',
      pkce: true,
      dpop: 'recommended',
      agent: false,
      scopes: ['openid', 'profile', 'email'],
      bffNote: false,
    },
    'mcp-server': null,
    agent: {
      kind: 'confidential',
      // A signed key only: an agent never holds a shared secret.
      authMethods: ['private_key_jwt'],
      grantTypes: ['authorization_code', 'refresh_token', TOKEN_EXCHANGE_GRANT],
      redirectForm: 'web',
      pkce: true,
      dpop: 'on',
      agent: true,
      scopes: ['openid', 'profile'],
      bffNote: false,
    },
    machine: {
      kind: 'confidential',
      authMethods: [
        'client_secret_basic',
        'client_secret_post',
        'private_key_jwt',
      ],
      grantTypes: ['client_credentials'],
      redirectForm: 'none',
      pkce: false,
      dpop: 'off',
      agent: false,
      scopes: [],
      bffNote: false,
    },
  });

/** The client an answer makes, or `null` for an answer that makes none (an MCP server). */
export function profileOf(type: AppType): ClientProfile | null {
  return APP_PROFILES[type];
}

/** Whether `value` is one of the answers, such as a `?type=` query value. */
export function isAppType(value: unknown): value is AppType {
  return (
    typeof value === 'string' &&
    (APP_TYPES as readonly string[]).includes(value)
  );
}

/** Whether a method authenticates with a shared secret. */
export function isSecretMethod(method: TokenEndpointAuthMethod): boolean {
  return method === 'client_secret_basic' || method === 'client_secret_post';
}

/**
 * The environments a realm lets a client take: those no laxer than the realm's ceiling
 * (`max_environment_laxity`, ADR-008 §2), laxest first. A realm pinned to `production` allows
 * production alone.
 */
export function environmentsWithin(
  ceiling: ClientEnvironment
): readonly ClientEnvironment[] {
  return CLIENT_ENVIRONMENTS.slice(CLIENT_ENVIRONMENTS.indexOf(ceiling));
}

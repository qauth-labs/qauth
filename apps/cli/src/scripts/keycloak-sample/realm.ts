/**
 * The sample realm of the end-to-end migration test (#1344), as Keycloak's
 * admin API takes it: what an ordinary realm holds, and what a migration meets
 * in one. Every secret in it is made up and starts with `fixture-only-`.
 *
 * The ids are fixed where Keycloak takes one, so a new export differs from the
 * last only in what Keycloak makes itself.
 */

export const REALM = 'acme';

/** The password of a person of the sample. */
export const passwordOf = (username: string): string =>
  `fixture-only-password-${username}`;

/**
 * How a password is hashed. Keycloak takes it from the realm's password policy
 * at the moment the password is set; without one it takes Argon2id.
 */
export const HASHING = Object.freeze({
  argon2: '',
  'pbkdf2-sha256': 'hashAlgorithm(pbkdf2-sha256) and hashIterations(27500)',
  'pbkdf2-sha512': 'hashAlgorithm(pbkdf2-sha512) and hashIterations(210000)',
  pbkdf2: 'hashAlgorithm(pbkdf2) and hashIterations(20000)',
});

/** The policy the realm is left with. */
export const PASSWORD_POLICY = 'length(12)';

export interface Person {
  readonly username: string;
  readonly id: string;
  /** Unset: the person has no password. */
  readonly hashing?: keyof typeof HASHING;
  /** Realm roles given to the person, beside the one everybody has. */
  readonly realmRoles?: readonly string[];
  /** The rest of their `UserRepresentation`. */
  readonly user?: Readonly<Record<string, unknown>>;
}

/** The authenticator app of `tara`, as Keycloak keeps one: 20 characters, whose bytes are the key. */
const TOTP = {
  type: 'otp',
  userLabel: 'Phone',
  secretData: JSON.stringify({ value: 'fixture-only-otp-key' }),
  credentialData: JSON.stringify({
    subType: 'totp',
    digits: 6,
    counter: 0,
    period: 30,
    algorithm: 'HmacSHA1',
  }),
};

const linkAtCorp = (username: string) => ({
  identityProvider: 'corp',
  userId: `corp-${username}`,
  userName: username,
});

export const PEOPLE: readonly Person[] = [
  {
    username: 'ada',
    id: '0d6f1c52-7a0e-4b7d-9c34-2e5b7a90d101',
    hashing: 'argon2',
    user: { groups: ['/staff/admins'] },
  },
  {
    username: 'boris',
    id: '1e7a2d63-8b1f-4c8e-8d45-3f6c8ba1e202',
    hashing: 'pbkdf2-sha256',
    user: { groups: ['/staff'] },
  },
  {
    username: 'chen',
    id: '2f8b3e74-9c20-4d9f-9e56-407d9cb2f303',
    hashing: 'pbkdf2-sha512',
    realmRoles: ['manager'],
  },
  {
    username: 'dana',
    id: '309c4f85-ad31-4ea0-af67-518eadc30404',
    hashing: 'pbkdf2',
  },
  {
    username: 'tara',
    id: '41ad5096-be42-4fb1-b078-629fbed41505',
    hashing: 'argon2',
    user: { credentials: [TOTP] },
  },
  {
    username: 'farid',
    id: '52be61a7-cf53-40c2-8189-73a0cfe52606',
    hashing: 'argon2',
    user: { federatedIdentities: [linkAtCorp('farid')] },
  },
  // Signs in through the identity provider alone.
  {
    username: 'gina',
    id: '63cf72b8-d064-41d3-929a-84b1d0f63707',
    user: { federatedIdentities: [linkAtCorp('gina')] },
  },
  {
    username: 'hugo',
    id: '74d083c9-e175-42e4-a3ab-95c2e1074808',
    hashing: 'argon2',
    user: { enabled: false },
  },
  {
    username: 'ines',
    id: '85e194da-f286-43f5-b4bc-a6d3f2185909',
    hashing: 'argon2',
    user: { email: undefined, emailVerified: false },
  },
];

/** The role every account of a realm has. A realm import gives it to nobody by itself. */
export const EVERYBODY = `default-roles-${REALM}`;

const userOf = ({ username, id, realmRoles = [], user }: Person) => ({
  id,
  username,
  firstName: `${username.charAt(0).toUpperCase()}${username.slice(1)}`,
  lastName: 'Sample',
  email: `${username}@acme.example`,
  emailVerified: true,
  enabled: true,
  realmRoles: [EVERYBODY, ...realmRoles],
  ...user,
});

const claimIn = (...tokens: ('id' | 'access' | 'userinfo')[]) => ({
  'id.token.claim': String(tokens.includes('id')),
  'access.token.claim': String(tokens.includes('access')),
  'userinfo.token.claim': String(tokens.includes('userinfo')),
});

const WEB_APP = {
  id: '96f2a5eb-0397-4406-85cd-b7e403296a0a',
  clientId: 'web-app',
  name: 'Acme Web',
  description: 'The storefront, a single-page app.',
  publicClient: true,
  standardFlowEnabled: true,
  directAccessGrantsEnabled: false,
  rootUrl: 'https://app.acme.example',
  baseUrl: '/',
  redirectUris: ['https://app.acme.example/callback', '/silent-renew'],
  webOrigins: ['https://app.acme.example'],
  attributes: {
    'pkce.code.challenge.method': 'S256',
    'post.logout.redirect.uris': 'https://app.acme.example/goodbye',
  },
  protocolMappers: [
    {
      name: 'roles',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-usermodel-realm-role-mapper',
      config: {
        'claim.name': 'roles',
        'jsonType.label': 'String',
        multivalued: 'true',
        ...claimIn('id', 'access'),
      },
    },
    {
      name: 'groups',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-group-membership-mapper',
      config: {
        'claim.name': 'groups',
        'full.path': 'true',
        ...claimIn('id', 'access'),
      },
    },
    {
      name: 'tenant',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-hardcoded-claim-mapper',
      config: {
        'claim.name': 'tenant',
        'claim.value': 'acme',
        'jsonType.label': 'String',
        ...claimIn('id', 'access'),
      },
    },
  ],
};

const ORDERS = {
  id: 'a703b6fc-14a8-4517-96de-c8f5143a7b0b',
  clientId: 'orders',
  name: 'Orders',
  description: 'The back office, a server-side app.',
  publicClient: false,
  clientAuthenticatorType: 'client-secret',
  secret: 'fixture-only-client-secret-orders',
  standardFlowEnabled: true,
  directAccessGrantsEnabled: false,
  redirectUris: ['https://orders.acme.example/oidc/callback'],
};

const REPORTS = {
  id: 'b814c70d-25b9-4628-a7ef-d906254b8c0c',
  clientId: 'reports',
  name: 'Nightly reports',
  description: 'A job that signs in as itself.',
  publicClient: false,
  clientAuthenticatorType: 'client-secret',
  secret: 'fixture-only-client-secret-reports',
  standardFlowEnabled: false,
  directAccessGrantsEnabled: false,
  serviceAccountsEnabled: true,
};

/** What people set up before they knew better: any path, and the password in the app's own form. */
const LEGACY = {
  id: 'c925d81e-36ca-4739-b8f0-ea17365c9d0d',
  clientId: 'legacy-portal',
  name: 'Legacy portal',
  publicClient: false,
  clientAuthenticatorType: 'client-secret',
  secret: 'fixture-only-client-secret-legacy',
  standardFlowEnabled: true,
  directAccessGrantsEnabled: true,
  redirectUris: ['https://legacy.acme.example/*'],
};

/** The identity provider the company's own accounts come from. Its id at Keycloak is `corp`. */
const CORP = {
  alias: 'corp',
  displayName: 'Acme Corp',
  providerId: 'oidc',
  enabled: true,
  trustEmail: true,
  config: {
    issuer: 'https://login.corp.example',
    authorizationUrl: 'https://login.corp.example/authorize',
    tokenUrl: 'https://login.corp.example/token',
    userInfoUrl: 'https://login.corp.example/userinfo',
    jwksUrl: 'https://login.corp.example/jwks',
    useJwksUrl: 'true',
    validateSignature: 'true',
    clientId: 'acme-keycloak',
    clientSecret: 'fixture-only-idp-secret-corp',
    clientAuthMethod: 'client_secret_basic',
    defaultScope: 'openid profile email',
    pkceEnabled: 'true',
    pkceMethod: 'S256',
  },
};

/** The realm in one call: no `clientScopes`, so Keycloak makes its own, as for a realm made by hand. */
export const REALM_REPRESENTATION = {
  realm: REALM,
  displayName: 'Acme',
  enabled: true,
  registrationAllowed: false,
  verifyEmail: true,
  loginWithEmailAllowed: true,
  resetPasswordAllowed: true,
  bruteForceProtected: true,
  roles: {
    realm: [
      { name: 'customer', description: 'Buys from Acme.' },
      { name: 'staff', description: 'Works at Acme.' },
      // A composite role: a manager is staff, and approves orders.
      {
        name: 'manager',
        description: 'Leads a team.',
        composite: true,
        composites: { realm: ['staff'], client: { orders: ['approve'] } },
      },
    ],
    client: {
      orders: [{ name: 'approve', description: 'Approves an order.' }],
    },
  },
  groups: [
    {
      name: 'staff',
      realmRoles: ['staff'],
      attributes: { office: ['Rotterdam'] },
      subGroups: [{ name: 'admins', realmRoles: ['manager'] }],
    },
  ],
  clients: [WEB_APP, ORDERS, REPORTS, LEGACY],
  identityProviders: [CORP],
  users: PEOPLE.map(userOf),
};

/** The role of the realm's own that everybody has through {@link EVERYBODY}. */
export const DEFAULT_ROLE = 'customer';

/** A client scope of the realm's own, and the clients that may ask for it. */
export const CLIENT_SCOPE = {
  name: 'orders:read',
  description: 'Reads orders.',
  protocol: 'openid-connect',
  attributes: {
    'include.in.token.scope': 'true',
    'display.on.consent.screen': 'true',
    'consent.screen.text': 'Read your orders',
  },
};
export const CLIENT_SCOPE_OF = [WEB_APP.id, REPORTS.id];

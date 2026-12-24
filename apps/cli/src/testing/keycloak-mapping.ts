import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  MAX_ACCESS_TOKEN_LIFESPAN_SECONDS,
  MAX_FAILED_LOGIN_ATTEMPTS,
  MAX_FAILED_LOGIN_LOCKOUT_SECONDS,
  MAX_FAILED_LOGIN_WINDOW_SECONDS,
  MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
  MIN_FAILED_LOGIN_WINDOW_SECONDS,
} from '@qauth-labs/server-config';
import {
  DEFAULT_PASSWORD_MIN_LENGTH,
  ID_TOKEN_SIGNED_RESPONSE_ALGS,
  PASSWORD_MIN_LENGTH_CEILING,
} from '@qauth-labs/shared-validation';

import {
  CLIENT_ATTRIBUTE_PATTERN_RULES,
  CLIENT_ATTRIBUTE_RULES,
  CLIENT_RULES,
} from '../commands/migrate/keycloak/client-rules';
import { BUILT_IN_CLIENTS } from '../commands/migrate/keycloak/clients';
import { PASSWORD_POLICY_RULES, SMTP_RULES } from '../commands/migrate/keycloak/policies';
import { COMPONENTS, REGISTRATION_POLICY } from '../commands/migrate/keycloak/realm-elements';
import {
  REALM_ATTRIBUTE_PATTERN_RULES,
  REALM_ATTRIBUTE_RULES,
  REALM_PATTERN_RULES,
  REALM_RULES,
} from '../commands/migrate/keycloak/realm-rules';
import {
  codeSpan,
  type Finding,
  meaningOf,
  type ReportLine,
  STATUS_ORDER,
} from '../commands/migrate/keycloak/report';
import { isOff, OFF, type RuleTable } from '../commands/migrate/keycloak/rules';
import { convertRealm } from './keycloak-realm';

/**
 * The mapping table of the docs page `operate/keycloak-migration.md` (#1345):
 * what becomes of each setting of a Keycloak export. Every row is an answer of
 * the converter. A setting with a rule in a rule table is asked of the rule. One
 * that code converts has a {@link Case} here for each outcome a reader should
 * know, and its row is the line the report has for it. So a rule that changes
 * changes the page.
 *
 * `realm-file.md` describes roles, groups, people, client scopes and protocol
 * mappers: their outcome depends on more than one setting.
 */

/** What becomes of a setting, and when. */
export interface Outcome {
  readonly setting: string;
  /** The value it is about, as Markdown; empty for every value that is not off. */
  readonly when: string;
  readonly finding: Finding;
}

export interface MappingSection {
  readonly heading: string;
  readonly intro: string;
  readonly outcomes: readonly Outcome[];
}

/** One outcome of a rule that is code: an export that has it, and the line that says so. */
interface Case {
  readonly setting: string;
  readonly when: string;
  /** The realm of the export. */
  readonly realm: Readonly<Record<string, unknown>>;
  /** The setting as the report names it, when that is not `setting`. */
  readonly element?: string;
}

type Members = Readonly<Record<string, unknown>>;

const ANY_OF = new Intl.ListFormat('en', { type: 'disjunction' });

/** One of `values` as a condition, in code spans. */
const is = (...values: readonly unknown[]): string =>
  ANY_OF.format(values.map((value) => codeSpan(String(value))));

const between = (min: number, max: number): string => `${is(min)} to ${is(max)}`;

/** A case of a setting of the realm. */
const ofRealm = (setting: string, when: string, realm: Members, element = setting): Case => ({
  setting,
  when,
  realm,
  element,
});

/** What each case of a client starts from: an app that signs people in, with a secret. */
const CLIENT: Members = {
  clientId: 'orders',
  redirectUris: ['https://orders.example.com/callback'],
  clientAuthenticatorType: 'client-secret',
  secret: 'an-example',
};

/** A case of a setting of a client. */
const ofClient = (
  setting: string,
  when: string,
  client: Members,
  element = setting,
  realm: Members = {}
): Case => ({
  setting,
  when,
  realm: { ...realm, clients: [{ ...CLIENT, ...client }] },
  element,
});

/** A case of one of a client's `attributes`, with the client's other members in `client`. */
const ofAttribute = (
  setting: string,
  when: string,
  attributes: Members,
  client: Members = {}
): Case =>
  ofClient(setting, when, { ...client, attributes }, `attributes[${JSON.stringify(setting)}]`);

/** A case of a clause of the password policy. */
const ofPassword = (setting: string, when: string, passwordPolicy: string): Case =>
  ofRealm(setting, when, { passwordPolicy }, `passwordPolicy[${JSON.stringify(setting)}]`);

const MAIL: Members = {
  host: 'smtp.example.com',
  port: '587',
  from: 'noreply@example.com',
  fromDisplayName: 'Example',
  auth: 'true',
  user: 'mailer',
  password: 'an-example',
  starttls: 'true',
};

/** A case of a setting of the mail server; `undefined` leaves one of {@link MAIL} out. */
const ofMail = (setting: string, when: string, members: Members = {}): Case =>
  ofRealm(setting, when, { smtpServer: { ...MAIL, ...members } }, `smtpServer.${setting}`);

/** The realm with a sign-in flow that asks for an authenticator app. */
const secondFactor = (requirement: 'REQUIRED' | 'CONDITIONAL'): Members => ({
  browserFlow: 'browser',
  authenticationFlows: [
    {
      alias: 'browser',
      topLevel: true,
      builtIn: true,
      authenticationExecutions: [{ flowAlias: 'second factor', requirement }],
    },
    {
      alias: 'second factor',
      topLevel: false,
      builtIn: true,
      authenticationExecutions: [{ authenticator: 'auth-otp-form', requirement: 'REQUIRED' }],
    },
  ],
});

const BRUTE_FORCE: Members = {
  bruteForceProtected: true,
  failureFactor: MAX_FAILED_LOGIN_ATTEMPTS,
  maxDeltaTimeSeconds: MAX_FAILED_LOGIN_WINDOW_SECONDS,
  maxFailureWaitSeconds: MAX_FAILED_LOGIN_LOCKOUT_SECONDS,
};
const NO_BRUTE_FORCE: Members = { ...BRUTE_FORCE, bruteForceProtected: false };
const PROTECTED = `${is('bruteForceProtected')} is on, `;

const REALM_CASES: readonly Case[] = [
  ofRealm('realm', '', {}),
  ofRealm('accessTokenLifespan', between(1, MAX_ACCESS_TOKEN_LIFESPAN_SECONDS), {
    accessTokenLifespan: MAX_ACCESS_TOKEN_LIFESPAN_SECONDS,
  }),
  ofRealm('accessTokenLifespan', `more than ${is(MAX_ACCESS_TOKEN_LIFESPAN_SECONDS)}`, {
    accessTokenLifespan: MAX_ACCESS_TOKEN_LIFESPAN_SECONDS + 1,
  }),
  ofRealm('ssoSessionMaxLifespan', '', { ssoSessionMaxLifespan: 36_000 }),
  ofRealm('registrationAllowed', is(true), { registrationAllowed: true }),
  ofRealm('registrationAllowed', is(false), { registrationAllowed: false }),
  ofRealm('verifyEmail', is(true), { verifyEmail: true }),
  ofRealm('verifyEmail', is(false), { verifyEmail: false }),
  ofRealm('bruteForceProtected', is(true), BRUTE_FORCE),
  ofRealm('bruteForceProtected', is(false), NO_BRUTE_FORCE),
  ofRealm('failureFactor', PROTECTED + between(1, MAX_FAILED_LOGIN_ATTEMPTS), BRUTE_FORCE),
  ofRealm(
    'maxDeltaTimeSeconds',
    PROTECTED + between(MIN_FAILED_LOGIN_WINDOW_SECONDS, MAX_FAILED_LOGIN_WINDOW_SECONDS),
    BRUTE_FORCE
  ),
  ofRealm(
    'maxFailureWaitSeconds',
    PROTECTED + between(MIN_FAILED_LOGIN_LOCKOUT_SECONDS, MAX_FAILED_LOGIN_LOCKOUT_SECONDS),
    BRUTE_FORCE
  ),
  ...['failureFactor', 'maxDeltaTimeSeconds', 'maxFailureWaitSeconds'].map((setting) =>
    ofRealm(setting, `${is('bruteForceProtected')} is off`, NO_BRUTE_FORCE)
  ),
  ofRealm('browserFlow', 'it asks everyone for a second factor', secondFactor('REQUIRED')),
  ofRealm('browserFlow', 'it asks some people for a second factor', secondFactor('CONDITIONAL')),
  ofRealm('browserFlow', 'a flow of your own, with no second factor', {
    browserFlow: 'own',
    authenticationFlows: [{ alias: 'own', topLevel: true, authenticationExecutions: [] }],
  }),
];

const component = (type: string): string => `components[${JSON.stringify(type)}]`;

const ofComponent = (type: string, setting = component(type), when = ''): Case =>
  ofRealm(
    setting,
    when,
    { components: { [type]: [{ name: 'one', providerId: 'one' }] } },
    type === REGISTRATION_POLICY ? component(type) : `${component(type)}["one"]`
  );

const LIST_CASES: readonly Case[] = [
  ofRealm(
    'identityProviders',
    '',
    { identityProviders: [{ alias: 'corp', providerId: 'oidc' }] },
    'identityProviders["corp"]'
  ),
  ofRealm(
    'identityProviders[…].config.clientSecret',
    '',
    { identityProviders: [{ alias: 'corp', config: { clientSecret: 'an-example' } }] },
    'identityProviders["corp"].config.clientSecret'
  ),
  ofRealm(
    'identityProviderMappers',
    '',
    { identityProviderMappers: [{ name: 'team', identityProviderAlias: 'corp' }] },
    'identityProviderMappers["corp/team"]'
  ),
  ...[...Object.keys(COMPONENTS), REGISTRATION_POLICY].map((type) => ofComponent(type)),
  ofComponent('com.example.Provider', 'components', 'of any other type'),
  ofRealm(
    'authenticationFlows',
    'Keycloak’s own',
    { authenticationFlows: [{ alias: 'browser', builtIn: true }] },
    'authenticationFlows["browser"]'
  ),
  ofRealm(
    'authenticationFlows',
    'your own',
    { authenticationFlows: [{ alias: 'own', builtIn: false }] },
    'authenticationFlows["own"]'
  ),
  ofRealm(
    'authenticatorConfig',
    'Keycloak’s own',
    { authenticatorConfig: [{ alias: 'review profile config' }] },
    'authenticatorConfig["review profile config"]'
  ),
  ofRealm(
    'authenticatorConfig',
    'your own',
    { authenticatorConfig: [{ alias: 'own' }] },
    'authenticatorConfig["own"]'
  ),
  ofRealm(
    'requiredActions',
    `on, with ${is('defaultAction')}`,
    { requiredActions: [{ alias: 'CONFIGURE_TOTP', enabled: true, defaultAction: true }] },
    'requiredActions["CONFIGURE_TOTP"]'
  ),
  ofRealm(
    'requiredActions',
    'any other',
    { requiredActions: [{ alias: 'CONFIGURE_TOTP', enabled: true, defaultAction: false }] },
    'requiredActions["CONFIGURE_TOTP"]'
  ),
  ofRealm('clientProfiles', '', { clientProfiles: { profiles: [{ name: 'strict' }] } }),
  ofRealm('clientPolicies', '', { clientPolicies: { policies: [{ name: 'strict' }] } }),
  ofRealm(
    'organizations',
    '',
    { organizations: [{ name: 'corp', alias: 'corp' }] },
    'organizations["corp"]'
  ),
  ofRealm('defaultDefaultClientScopes', '', { defaultDefaultClientScopes: ['email'] }),
  ofRealm('defaultOptionalClientScopes', '', { defaultOptionalClientScopes: ['phone'] }),
];

const PASSWORD_CASES: readonly Case[] = [
  ofPassword(
    'length',
    between(DEFAULT_PASSWORD_MIN_LENGTH, PASSWORD_MIN_LENGTH_CEILING),
    `length(${DEFAULT_PASSWORD_MIN_LENGTH})`
  ),
  ofPassword(
    'length',
    `less than ${is(DEFAULT_PASSWORD_MIN_LENGTH)}`,
    `length(${DEFAULT_PASSWORD_MIN_LENGTH - 1})`
  ),
  ofPassword(
    'length',
    `more than ${is(PASSWORD_MIN_LENGTH_CEILING)}`,
    `length(${PASSWORD_MIN_LENGTH_CEILING + 1})`
  ),
];

const MAIL_CASES: readonly Case[] = [
  ofMail('host', 'a public host'),
  ofMail('host', 'a private address, or `localhost`', { host: '10.0.0.25' }),
  ofMail('port', ''),
  ofMail('port', 'not set', { port: undefined }),
  ofMail('from', ''),
  ofMail('fromDisplayName', ''),
  ofMail('fromDisplayName', 'not set', { fromDisplayName: undefined }),
  ofMail('user', ''),
  ofMail('password', ''),
  ofMail('ssl', is(true), { ssl: 'true' }),
  ofMail('starttls', `${is(true)}, and ${is('ssl')} is off`),
  ofMail('starttls', `${is(true)}, and ${is('ssl')} is on`, { ssl: 'true' }),
  ofMail('starttls', `off, and so is ${is('ssl')}`, { starttls: 'false' }),
  ofRealm(
    'smtpServer',
    `${is('auth')} is off`,
    { smtpServer: { ...MAIL, auth: 'false', user: undefined, password: undefined } },
    'smtpServer'
  ),
];

/** The app's own key, for a client that signs in with one. */
const KEY_CLIENT: Members = { clientAuthenticatorType: 'client-jwt', secret: undefined };
/** The public key of RFC 7517, Appendix A.1. */
const PUBLIC_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4',
  y: '4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM',
};
const URL_KEYS: Members = {
  'use.jwks.url': 'true',
  'jwks.url': 'https://orders.example.com/jwks.json',
};
const OWN_KEY = `the client signs in with ${is('client-jwt')}`;

/** The certificate of a client of the fixture exports. */
function fixtureCertificate(): string {
  const path = join(__dirname, '../../fixtures/keycloak/keycloak-24.json');
  const { clients } = JSON.parse(readFileSync(path, 'utf8')) as {
    clients: { attributes?: Record<string, string> }[];
  };
  const name = 'jwt.credential.certificate';
  const certificate = clients.find(({ attributes }) => attributes?.[name])?.attributes?.[name];
  if (certificate === undefined) throw new Error(`No client of ${path} has a certificate.`);
  return certificate;
}

const CLIENT_SCOPES: Members = {
  clientScopes: [{ name: 'orders:read', protocol: 'openid-connect' }],
};
/** The same scope for people with a role alone, which leaves it out. */
const SCOPE_OF_A_ROLE: Members = {
  ...CLIENT_SCOPES,
  roles: { realm: [{ name: 'auditor' }] },
  scopeMappings: [{ clientScope: 'orders:read', roles: ['auditor'] }],
};

/** An app that gets tokens for itself alone. */
const MACHINE: Members = { standardFlowEnabled: false, serviceAccountsEnabled: true };
const NO_PEOPLE = 'nobody signs in to the app';

const CLIENT_CASES: readonly Case[] = [
  ofClient('clientId', '', {}),
  ofClient('clientId', is(...BUILT_IN_CLIENTS), { clientId: [...BUILT_IN_CLIENTS][0] }),
  ofClient('clientId', is('system'), { clientId: 'system' }),
  ofClient('clientId', 'an `https` URL with a path', {
    clientId: 'https://orders.example.com/client.json',
  }),
  ofClient('protocol', is('saml'), { protocol: 'saml' }),
  ofClient('bearerOnly', is(true), { bearerOnly: true }),
  ofClient('enabled', is(false), { enabled: false }),
  ofClient('name', '', { name: 'Orders' }),
  ofClient('name', 'not set', {}),
  ofClient('description', '', { description: 'Takes orders.' }),
  ofClient('publicClient', is(true), { publicClient: true }),
  ofClient('publicClient', is(false), { publicClient: false }),
  ofClient('clientAuthenticatorType', is('client-secret'), {}),
  ofClient(
    'clientAuthenticatorType',
    `${is('client-secret')}, sent as ${is('client_secret_post')}`,
    { attributes: { 'client.secret.authentication.allowed.method': 'client_secret_post' } }
  ),
  ofClient('clientAuthenticatorType', is('client-jwt'), { ...KEY_CLIENT, attributes: URL_KEYS }),
  ofClient('clientAuthenticatorType', `${is('client-jwt')}, with no key`, KEY_CLIENT),
  ofClient('clientAuthenticatorType', is('client-secret-jwt'), {
    clientAuthenticatorType: 'client-secret-jwt',
  }),
  ofClient('clientAuthenticatorType', is('client-x509'), {
    clientAuthenticatorType: 'client-x509',
  }),
  ofClient('clientAuthenticatorType', `${is('publicClient')} is on`, { publicClient: true }),
  ofClient('secret', `the client signs in with ${is('client-secret')}`, {}),
  ofClient('secret', `${is('publicClient')} is on`, { publicClient: true }),
  ofClient('secret', OWN_KEY, {
    clientAuthenticatorType: 'client-jwt',
    attributes: URL_KEYS,
  }),
  ofClient('redirectUris', 'an exact URI', {}, 'redirectUris[0]'),
  ofClient(
    'redirectUris',
    'a relative one',
    { rootUrl: 'https://orders.example.com', redirectUris: ['/callback'] },
    'redirectUris[0]'
  ),
  ofClient(
    'redirectUris',
    'one with a wildcard',
    { redirectUris: ['https://orders.example.com/*'] },
    'redirectUris[0]'
  ),
  ofClient('redirectUris', `${is('standardFlowEnabled')} is off`, MACHINE, 'redirectUris[0]'),
  ofClient('standardFlowEnabled', 'with a redirect URI that carries over', {}),
  ofClient('standardFlowEnabled', `with one, and ${is('use.refresh.tokens')} is off`, {
    attributes: { 'use.refresh.tokens': 'false' },
  }),
  ofClient('standardFlowEnabled', 'with no redirect URI that carries over', {
    redirectUris: ['https://orders.example.com/*'],
  }),
  ofClient('serviceAccountsEnabled', '', { serviceAccountsEnabled: true }),
  ofClient('serviceAccountsEnabled', `${is('publicClient')} is on`, {
    serviceAccountsEnabled: true,
    publicClient: true,
  }),
  ofClient(
    'defaultClientScopes',
    'those that carry over',
    { defaultClientScopes: ['orders:read'] },
    'defaultClientScopes',
    CLIENT_SCOPES
  ),
  ofClient(
    'defaultClientScopes',
    `those that carry over, and ${NO_PEOPLE}`,
    { ...MACHINE, defaultClientScopes: ['orders:read', 'profile'] },
    'defaultClientScopes',
    CLIENT_SCOPES
  ),
  ofClient('defaultClientScopes', `none carries over, and ${NO_PEOPLE}`, {
    ...MACHINE,
    defaultClientScopes: ['profile', 'roles'],
  }),
  ofClient(
    'defaultClientScopes',
    `none carries over, but one of ${is('optionalClientScopes')} does, and ${NO_PEOPLE}`,
    {
      ...MACHINE,
      defaultClientScopes: ['profile', 'roles'],
      optionalClientScopes: ['orders:read'],
    },
    'defaultClientScopes',
    CLIENT_SCOPES
  ),
  ofClient(
    'optionalClientScopes',
    'those that carry over',
    { optionalClientScopes: ['orders:read'] },
    'optionalClientScopes',
    CLIENT_SCOPES
  ),
  ofClient('optionalClientScopes', `none carries over, and ${NO_PEOPLE}`, {
    ...MACHINE,
    optionalClientScopes: ['address', 'microprofile-jwt'],
  }),
  ...['defaultClientScopes', 'optionalClientScopes'].map((setting) =>
    ofClient(
      setting,
      'a scope that is left out',
      { [setting]: ['orders:read'] },
      `${setting}["orders:read"]`,
      SCOPE_OF_A_ROLE
    )
  ),
  ofClient('serviceAccount.roles', '', { serviceAccountsEnabled: true }, 'serviceAccount.roles', {
    roles: { realm: [{ name: 'auditor' }] },
    users: [
      {
        username: 'service-account-orders',
        serviceAccountClientId: 'orders',
        realmRoles: ['auditor'],
      },
    ],
  }),
];

const DEVICE = 'oauth2.device.authorization.grant.enabled';
const PKCE = 'pkce.code.challenge.method';
const POST_LOGOUT = 'post.logout.redirect.uris';
const BACK_CHANNEL: Members = {
  'backchannel.logout.url': 'https://orders.example.com/logout',
  'backchannel.logout.session.required': 'true',
};

const clientAttributeCases = (): readonly Case[] => [
  ofAttribute('jwks.url', `${is('use.jwks.url')} is on, and ${OWN_KEY}`, URL_KEYS, KEY_CLIENT),
  ofAttribute(
    'jwks.string',
    `${is('use.jwks.string')} is on, and ${OWN_KEY}`,
    { 'use.jwks.string': 'true', 'jwks.string': JSON.stringify({ keys: [PUBLIC_KEY] }) },
    KEY_CLIENT
  ),
  ofAttribute(
    'jwt.credential.certificate',
    OWN_KEY,
    { 'jwt.credential.certificate': fixtureCertificate() },
    KEY_CLIENT
  ),
  ofAttribute(
    'jwt.credential.public.key',
    OWN_KEY,
    {
      'jwt.credential.public.key': createPublicKey({ key: PUBLIC_KEY, format: 'jwk' })
        .export({ type: 'spki', format: 'der' })
        .toString('base64'),
    },
    KEY_CLIENT
  ),
  ofAttribute('client.secret.authentication.allowed.method', '', {
    'client.secret.authentication.allowed.method': 'client_secret_post',
  }),
  ofAttribute(DEVICE, '', { [DEVICE]: 'true' }),
  ofAttribute(PKCE, is('S256'), { [PKCE]: 'S256' }),
  ofAttribute(PKCE, 'not set', {}),
  ofAttribute(PKCE, is('plain'), { [PKCE]: 'plain' }),
  ofAttribute(POST_LOGOUT, 'a URI', { [POST_LOGOUT]: 'https://orders.example.com/bye' }),
  ofAttribute(POST_LOGOUT, is('+'), { [POST_LOGOUT]: '+' }),
  ofAttribute(POST_LOGOUT, is('-'), { [POST_LOGOUT]: '-' }),
  ofAttribute(POST_LOGOUT, 'not set', {}),
  ofAttribute('backchannel.logout.url', '', BACK_CHANNEL),
  ofAttribute('backchannel.logout.session.required', '', BACK_CHANNEL),
  ofAttribute(
    'backchannel.logout.session.required',
    `${is('backchannel.logout.url')} is not set, or does not carry over`,
    { 'backchannel.logout.session.required': 'true' }
  ),
  ofAttribute('dpop.bound.access.tokens', '', { 'dpop.bound.access.tokens': 'true' }),
  ofAttribute('id.token.signed.response.alg', is(...ID_TOKEN_SIGNED_RESPONSE_ALGS), {
    'id.token.signed.response.alg': ID_TOKEN_SIGNED_RESPONSE_ALGS[0],
  }),
  ofAttribute('id.token.signed.response.alg', 'any other', {
    'id.token.signed.response.alg': 'HS256',
  }),
];

/** The outcomes of `cases`: the line the report on each one's export has for its setting. */
async function caseOutcomes(cases: readonly Case[]): Promise<Outcome[]> {
  return Promise.all(
    cases.map(async ({ setting, when, realm, element }) => {
      const { realm: ofTheRealm, clients } = (await convertRealm(realm)).report;
      const lines: readonly ReportLine[] =
        realm['clients'] === undefined ? ofTheRealm : clients.flatMap((client) => client.lines);
      const finding = lines.find((line) => line.element === element);
      if (finding === undefined) {
        throw new Error(`The report has no line for ${element} (${when || 'set'}).`);
      }
      return { setting, when, finding };
    })
  );
}

/** A value that is on, and that no rule names. */
const ANY = 'a value of its own';

/**
 * The outcomes of the rules of a table. A setting in `cases` reaches its rule
 * only when no case holds. A rule that says of every value that it is off has
 * none.
 */
export function ruleOutcomes(rules: RuleTable, cases: readonly Outcome[] = []): Outcome[] {
  const inCode = new Set(cases.map(({ setting }) => setting));
  return Object.entries(rules)
    .flatMap(([setting, rule]): Outcome[] => {
      const outcome = (when: string, value: unknown): Outcome => ({
        setting,
        when,
        finding: rule(value),
      });
      const same = (rule.same ?? []).filter((value) => !isOff(value));
      if (inCode.has(setting)) return [outcome('any other case', same[0] ?? ANY)];
      if (same.length === 0) return [outcome('', ANY)];
      return [outcome(is(...same), same[0]), outcome(`other than ${is(...same)}`, ANY)];
    })
    .filter(({ finding }) => finding.detail !== OFF.detail);
}

/** What becomes of each setting of an export, by where the export holds it. */
export async function mappingSections(): Promise<MappingSection[]> {
  const section = async (
    heading: string,
    intro: string,
    cases: readonly Case[],
    ...tables: readonly RuleTable[]
  ): Promise<MappingSection> => {
    const own = await caseOutcomes(cases);
    return {
      heading,
      intro,
      outcomes: [...own, ...tables.flatMap((table) => ruleOutcomes(table, own))],
    };
  };
  // `realm-file.md` has a table of the protocol mappers.
  const clientRules = Object.fromEntries(
    Object.entries(CLIENT_RULES).filter(([member]) => member !== 'protocolMappers')
  );
  return Promise.all([
    section(
      'Settings of the realm',
      'The members of the realm itself.',
      REALM_CASES,
      REALM_RULES,
      REALM_PATTERN_RULES
    ),
    section(
      'Attributes of the realm',
      'What the realm’s `attributes` hold. Keycloak writes some settings of the table above here too: they mean the same.',
      [],
      REALM_ATTRIBUTE_RULES,
      REALM_ATTRIBUTE_PATTERN_RULES
    ),
    section(
      'Password policy',
      'The parts of the realm’s `passwordPolicy`, such as `length(12) and digits(1)`.',
      PASSWORD_CASES,
      PASSWORD_POLICY_RULES
    ),
    section('Mail server', 'The members of the realm’s `smtpServer`.', MAIL_CASES, SMTP_RULES),
    section(
      'Providers, flows and other lists',
      'The report has a line for each entry of these.',
      LIST_CASES
    ),
    section('Settings of a client', 'The members of each client.', CLIENT_CASES, clientRules),
    section(
      'Attributes of a client',
      'What a client’s `attributes` hold.',
      clientAttributeCases(),
      CLIENT_ATTRIBUTE_RULES,
      CLIENT_ATTRIBUTE_PATTERN_RULES
    ),
  ]);
}

function groupedBy<T>(items: readonly T[], keyOf: (item: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const key = keyOf(item);
    groups.set(key, [...(groups.get(key) ?? []), item]);
  }
  return groups;
}

/** The outcomes of each row, in the report's order: those that say the same share one. */
function rowsOf(outcomes: readonly Outcome[]): Outcome[][] {
  const rows = [
    ...groupedBy(outcomes, ({ finding: { status, target, issue, detail } }) =>
      JSON.stringify([status, target, issue, detail])
    ).values(),
  ];
  return STATUS_ORDER.flatMap((status) =>
    rows.filter(([{ finding }]) => finding.status === status)
  );
}

/** The settings of a row, each condition after those it is for. */
const settingsOf = (row: readonly Outcome[]): string =>
  [...groupedBy(row, ({ when }) => when)]
    .map(([when, outcomes]) => {
      const settings = outcomes.map(({ setting }) => codeSpan(setting)).join(', ');
      return when === '' ? settings : `${settings}: ${when}`;
    })
    .join('; ');

/** `sections` as Markdown: a heading and a table for each. */
export function renderMapping(sections: readonly MappingSection[]): string {
  return sections
    .map(({ heading, intro, outcomes }) =>
      [
        `### ${heading}`,
        intro,
        [
          '| In Keycloak | Status | In QAuth |',
          '| --- | --- | --- |',
          ...rowsOf(outcomes).map((row) => {
            const [{ finding }] = row;
            const target = finding.target === undefined ? '' : `${codeSpan(finding.target)}: `;
            return `| ${settingsOf(row)} | ${finding.status} | ${target}${meaningOf(finding)} |`;
          }),
        ].join('\n'),
      ].join('\n\n')
    )
    .join('\n\n');
}

const START = '<!-- mapping:start';
const END = '<!-- mapping:end -->';

/**
 * `page` with `mapping` between its two markers, in place of what was there.
 *
 * @throws Error when the page has not one of each marker, in this order
 */
export function withMapping(page: string, mapping: string): string {
  const parts = page.split(START);
  const after = parts[1]?.split(END) ?? [];
  const note = after[0]?.indexOf('-->') ?? -1;
  if (parts.length !== 2 || after.length !== 2 || note === -1) {
    throw new Error(`The page needs one "${START} … -->" and, after it, one "${END}".`);
  }
  return `${parts[0]}${START}${after[0].slice(0, note)}-->\n\n${mapping}\n\n${END}${after[1]}`;
}

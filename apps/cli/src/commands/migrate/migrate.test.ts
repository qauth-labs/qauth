import { pbkdf2Sync } from 'node:crypto';
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { verify } from '@node-rs/argon2';
import { safeParseRealmFile } from '@qauth-labs/realm-file';
import { assert, beforeAll, describe, expect, it } from 'vitest';

import { runCli } from '../../cli';
import { EXIT } from '../../exit-codes';
import { testRuntime } from '../../testing/fake-server';
import type {
  ClientReport,
  MigrationReport,
  ReportLine,
} from './keycloak/report';
import type { UserRecord } from './keycloak/users';

/**
 * `qauth migrate keycloak` (#1337) on whole exports: the realm `acme` as
 * Keycloak 24, 25 and 26 export it, each in another layout, and as the admin
 * console of 26 does. Every secret in them is made up, and starts with
 * `fixture-only-`, but for the password hashes: those are real ones, of
 * `fixture-only-password-<name>`. The rules' edge cases are in the tests of
 * `keycloak/`.
 */

const FIXTURES = join(__dirname, '..', '..', '..', 'fixtures', 'keycloak');
const PARTIAL = 'keycloak-26-partial.json';

/** The full exports: a file of one realm, a directory with pages of users, a file of every realm. */
const EXPORTS = [
  ['24', 'keycloak-24.json', '24.0.5'],
  ['25', 'keycloak-25', '25.0.6'],
  ['26', 'keycloak-26.json', '26.8.2'],
] as const;

const newDirectory = (): string =>
  mkdtempSync(join(tmpdir(), 'qauth-migrate-'));

/** Run the command. It must call no server, so its `fetch` fails the test. */
async function migrate(args: readonly string[]) {
  const test = testRuntime(() => {
    throw new Error('the command called a server');
  });
  const code = await runCli(['migrate', 'keycloak', ...args], test.runtime);
  return { code, stdout: test.stdout(), stderr: test.stderr() };
}

interface Output {
  readonly file: Record<string, unknown> & {
    clients: Record<string, unknown>[];
  };
  readonly report: MigrationReport;
  readonly markdown: string;
  readonly users: readonly UserRecord[];
  /** Everything the command wrote, to the disk and to the terminal, but for the users file. */
  readonly everything: string;
}

/** The files the command writes for an export with people. */
const FILES = ['realm.json', 'report.json', 'report.md', 'users.jsonl'];

async function converted(fixture: string, ...flags: string[]): Promise<Output> {
  const out = join(newDirectory(), 'out');
  const run = await migrate([
    join(FIXTURES, fixture),
    '--realm',
    'acme',
    '--out',
    out,
    ...flags,
  ]);
  expect(run.code, run.stderr).toBe(EXIT.ok);
  // A partial export has no people, so no users file.
  const usersPath = join(out, 'users.jsonl');
  const people = fixture !== PARTIAL;
  expect(readdirSync(out).sort()).toEqual(people ? FILES : FILES.slice(0, 3));
  const [realm, json, markdown] = [
    'realm.json',
    'report.json',
    'report.md',
  ].map((name) => readFileSync(join(out, name), 'utf8'));
  assert.isDefined(realm);
  assert.isDefined(json);
  assert.isDefined(markdown);
  return {
    file: JSON.parse(realm) as Output['file'],
    report: JSON.parse(json) as MigrationReport,
    markdown,
    users: people
      ? readFileSync(usersPath, 'utf8')
          .trimEnd()
          .split('\n')
          .map((line) => JSON.parse(line) as UserRecord)
      : [],
    everything: [realm, json, markdown, run.stdout, run.stderr].join('\n'),
  };
}

const lineOf = (lines: readonly ReportLine[], element: string): ReportLine => {
  const found = lines.filter((line) => line.element === element);
  expect(found, element).toHaveLength(1);
  return found[0] as ReportLine;
};

const reportOfClient = (report: MigrationReport, id: string): ClientReport => {
  const found = report.clients.find((client) => client.client_id === id);
  if (found === undefined) throw new Error(`no client ${id} in the report`);
  return found;
};

/** Every value of a member that holds a secret, at any depth of `value`. */
function secretsOf(value: unknown): string[] {
  if (Array.isArray(value)) return value.flatMap(secretsOf);
  if (typeof value !== 'object' || value === null) return [];
  return Object.entries(value).flatMap(([name, member]) =>
    ['secret', 'clientSecret', 'password'].includes(name)
      ? [member]
          .flat()
          .filter((entry): entry is string => typeof entry === 'string')
      : secretsOf(member)
  );
}

/** The text of every file of a fixture. */
function textsOf(fixture: string): string[] {
  const path = join(FIXTURES, fixture);
  return fixture.endsWith('.json')
    ? [readFileSync(path, 'utf8')]
    : readdirSync(path).map((name) => readFileSync(join(path, name), 'utf8'));
}

/** A user of an export, as far as their roles go. */
interface Person {
  readonly id: string;
  readonly username?: string;
  readonly serviceAccountClientId?: string;
  readonly realmRoles?: string[];
  readonly clientRoles?: Record<string, string[]>;
  readonly groups?: string[];
}

/** The people of the realm `acme` in a fixture, and whether each is one of a user storage provider. */
function peopleOf(
  fixture: string
): [name: string, person: Person, federated: boolean][] {
  const documents = textsOf(fixture).flatMap(
    (text) => [JSON.parse(text)].flat() as Record<string, unknown>[]
  );
  return documents
    .filter((document) => document['realm'] === 'acme')
    .flatMap((document) =>
      ['users', 'federatedUsers'].flatMap((member) =>
        ((document[member] ?? []) as Person[]).map((user) => ({
          user,
          federated: member === 'federatedUsers',
        }))
      )
    )
    .filter(({ user }) => user.serviceAccountClientId === undefined)
    .map(({ user, federated }) => [
      user.username ?? user.id.replace(/^.*:/, ''),
      user,
      federated,
    ]);
}

/**
 * The roles each of them has in Keycloak, worked out by hand from the
 * fixtures: held directly, through a group or one above it, and within a
 * composite or the default role, which Keycloak adds to a person of a user
 * storage provider without exporting it. Left out are Keycloak's own, which have
 * nothing in QAuth to open: `offline_access`, `uma_authorization`, the default
 * role itself and the roles of `account`.
 */
const EFFECTIVE_ROLES = JSON.parse(
  readFileSync(join(FIXTURES, 'effective-roles.json'), 'utf8')
) as Record<string, string[]>;

/** What each person of a fixture has beside a name, an address and a password (#1343). */
const PEOPLE: Readonly<Record<string, object>> = {
  jane: {
    roles: [{ role: 'auditor' }],
    groups: ['default-roles', 'staff', 'staff:admins'],
    attributes: { department: 'logistics', costCenter: '4711' },
  },
  omar: {
    // `director` is a composite of a composite and of a role of `orders`.
    roles: [
      { role: 'auditor' },
      { role: 'director' },
      { role: 'manager' },
      { role: 'approve', client_id: 'orders' },
      { role: 'manage', client_id: 'orders' },
      { role: 'staff' },
    ],
    groups: ['customers', 'default-roles'],
  },
};

/** The kind of hash each person of a fixture has: jane, then omar. */
const HASHES: Readonly<Record<string, readonly string[]>> = {
  'keycloak-24.json': ['pbkdf2-sha512', 'pbkdf2-sha256'],
  'keycloak-25': ['argon2id', 'pbkdf2-sha1'],
  'keycloak-26.json': ['argon2id', 'pbkdf2-sha256'],
};

/** Whether `hash`, in the form of the users file, is of `password`. PBKDF2 as #1342 defines its form. */
async function verifies(hash: string, password: string): Promise<boolean> {
  const pbkdf2 = /^\$pbkdf2-(sha\d+)\$i=(\d+)\$([^$]+)\$([^$]+)$/.exec(hash);
  if (pbkdf2 === null) return verify(hash, password);
  const [digest, iterations, salt, tag] = pbkdf2.slice(1) as [
    string,
    string,
    string,
    string,
  ];
  const expected = Buffer.from(tag, 'base64');
  return pbkdf2Sync(
    password,
    Buffer.from(salt, 'base64'),
    Number(iterations),
    expected.length,
    digest
  ).equals(expected);
}

// The command loads the converter when it runs. Load it here, so that the first
// test does not spend its own time on it.
beforeAll(async () => {
  await import('./keycloak/convert');
}, 60_000);

describe.each(EXPORTS)(
  'qauth migrate keycloak, on an export of Keycloak %s',
  (_, fixture, version) => {
    it('writes a realm file its own parser reads', async () => {
      const { file } = await converted(fixture);
      const parsed = safeParseRealmFile(file);
      expect(parsed).toMatchObject({ success: true });
      expect(file).toMatchObject({
        format: 'urn:qauth:realm-file:v1-rc.0',
        realm: 'acme',
      });
    });

    it('maps the realm settings to policies', async () => {
      const { file, report } = await converted(fixture);
      expect(file['policies']).toMatchObject({
        tokens: {
          accessTokenLifespanSeconds: 300,
          refreshTokenLifespanSeconds: 36_000,
        },
        accounts: { allowSignUp: true, requireVerifiedAccount: true },
        bruteForce: { maxAttempts: 5, lockoutSeconds: 900 },
        password: { minLength: 16 },
        mail: {
          provider: 'smtp',
          fromAddress: 'no-reply@acme.example',
          fromName: 'Acme',
          smtp: {
            host: 'smtp.acme.example',
            port: 587,
            secure: false,
            user: 'acme-mailer',
          },
        },
      });
      const statuses = Object.fromEntries(
        report.realm.map((line) => [line.element, line.status])
      );
      expect(statuses).toMatchObject({
        accessTokenLifespan: 'mapped',
        ssoSessionMaxLifespan: 'changed',
        registrationAllowed: 'needs-operator',
        browserFlow: 'needs-operator',
        verifyEmail: 'mapped',
        failureFactor: 'changed',
        maxDeltaTimeSeconds: 'dropped',
        maxFailureWaitSeconds: 'changed',
        'smtpServer.host': 'mapped',
        'smtpServer.password': 'needs-secret',
        'passwordPolicy["length"]': 'mapped',
        'passwordPolicy["digits"]': 'dropped',
        'passwordPolicy["specialChars"]': 'dropped',
      });
    });

    it('maps each client by the rules', async () => {
      const { file } = await converted(fixture);
      const clients = Object.fromEntries(
        file.clients.map((entry) => [entry['client_id'], entry])
      );
      expect(Object.keys(clients).sort()).toEqual([
        'billing',
        'documents',
        'kiosk',
        'orders',
        'reports',
        'web-app',
      ]);

      const stock = [
        'address',
        'email',
        'offline_access',
        'openid',
        'phone',
        'profile',
      ];
      const withRead = [...stock, 'orders:read'].sort();
      // Public, with PKCE: the exact and the resolved URIs are kept, the wildcard is not.
      expect(clients['web-app']).toEqual({
        client_id: 'web-app',
        name: 'Acme Web',
        description: 'The storefront.',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          'http://localhost:4200/callback',
          'https://www.acme.example/callback',
          'https://www.acme.example/silent-renew',
        ],
        post_logout_redirect_uris: [
          'http://localhost:4200/callback',
          'https://www.acme.example/callback',
          'https://www.acme.example/goodbye',
          'https://www.acme.example/silent-renew',
        ],
        require_pkce: true,
        scopes: withRead,
        token_endpoint_auth_method: 'none',
      });
      expect(clients['orders']).toEqual({
        client_id: 'orders',
        name: 'Orders',
        description: 'Back office of the shop.',
        grant_types: [
          'authorization_code',
          'client_credentials',
          'refresh_token',
        ],
        response_types: ['code'],
        redirect_uris: ['https://orders.acme.example/oidc/callback'],
        post_logout_redirect_uris: ['https://orders.acme.example/'],
        backchannel_logout_uri: 'https://orders.acme.example/oidc/logout',
        backchannel_logout_session_required: true,
        id_token_signed_response_alg: 'ES384',
        dpop_bound_access_tokens: true,
        require_pkce: true,
        // Not `orders:manage`, which Keycloak gives to people with a role alone.
        scopes: withRead,
        token_endpoint_auth_method: 'client_secret_basic',
      });
      expect(clients['reports']).toEqual({
        client_id: 'reports',
        name: 'Nightly reports',
        grant_types: ['client_credentials'],
        response_types: [],
        require_pkce: true,
        // Nobody signs in to it, so it has no scope that speaks of a person.
        scopes: ['orders:read'],
        token_endpoint_auth_method: 'private_key_jwt',
        jwks: {
          keys: [
            expect.objectContaining({
              kty: 'RSA',
              use: 'sig',
              kid: expect.any(String),
              e: 'AQAB',
            }),
          ],
        },
      });
      expect(clients['billing']).toMatchObject({
        grant_types: ['authorization_code'],
        redirect_uris: ['https://billing.acme.example/callback'],
        token_endpoint_auth_method: 'private_key_jwt',
        jwks_uri: 'https://billing.acme.example/.well-known/jwks.json',
        scopes: stock,
      });
      expect(clients['billing']).not.toHaveProperty(
        'id_token_signed_response_alg'
      );
      expect(clients['kiosk']).toMatchObject({
        grant_types: [
          'refresh_token',
          'urn:ietf:params:oauth:grant-type:device_code',
        ],
        response_types: [],
        token_endpoint_auth_method: 'none',
      });
      // Keycloak 26 has a setting for how the secret is sent.
      expect(clients['documents']?.['token_endpoint_auth_method']).toBe(
        version.startsWith('26') ? 'client_secret_post' : 'client_secret_basic'
      );
    });

    it('converts the client scopes, each open to the clients that had it', async () => {
      const { file, report } = await converted(fixture);
      const people = ['billing', 'documents', 'kiosk', 'orders', 'web-app'];
      expect(file['scopes']).toEqual([
        {
          scope: 'address',
          text: { en: 'View your postal address' },
          clients: people,
        },
        {
          scope: 'orders:read',
          text: { en: 'Read your orders' },
          clients: ['orders', 'reports', 'web-app'],
        },
        {
          scope: 'phone',
          text: { en: 'View your phone number' },
          clients: people,
        },
      ]);
      const status = (element: string) =>
        lineOf(report.realm, `clientScopes["${element}"]`).status;
      for (const name of [
        'roles',
        'web-origins',
        'acr',
        'microprofile-jwt',
        'role_list',
      ]) {
        expect(status(name), name).toBe('dropped');
      }
      expect(status('orders:manage')).toBe('needs-operator');

      // Keycloak gives these without a request, so each app is told to ask for them.
      const lines = reportOfClient(report, 'web-app').lines;
      expect(lineOf(lines, 'defaultClientScopes')).toMatchObject({
        status: 'changed',
        value: 'profile email',
      });
      expect(lineOf(lines, 'optionalClientScopes').status).toBe('mapped');
    });

    it('converts the protocol mappers, and says what became of each', async () => {
      const { file, report } = await converted(fixture);
      const mappers = (file['mappers'] as Record<string, unknown>[]).map(
        ({ client_id, scope, name }) =>
          `${String(client_id ?? scope)}/${String(name)}`
      );
      expect(mappers.sort()).toEqual([
        'orders/approval limit',
        'orders/department',
        'orders/order roles',
        'orders/realm roles',
        'orders/tenant',
        'orders:read/cost center',
        'orders:read/groups',
        'profile/family name',
        'profile/given name',
      ]);
      expect(file['policies']).toMatchObject({
        userProfile: {
          fields: [
            // Every new realm's own (#1094), which the person edits.
            expect.objectContaining({ name: 'name', editor: 'user' }),
            ...['department', 'lastName', 'firstName', 'costCenter'].map(
              (name) => expect.objectContaining({ name, editor: 'admin' })
            ),
          ],
        },
      });
      const statuses = Object.fromEntries(
        reportOfClient(report, 'orders')
          .lines.filter((line) => line.element.startsWith('protocolMappers'))
          .map((line) => [
            line.element.slice('protocolMappers["'.length, -2),
            line.status,
          ])
      );
      expect(statuses).toEqual({
        department: 'changed',
        'orders-audience': 'needs-operator',
        'realm roles': 'changed',
        // Carried over whole, but for the introspection answer.
        'order roles': 'changed',
        tenant: 'changed',
        'approval limit': 'changed',
        // It writes `email`, which QAuth sets itself.
        login: 'dropped',
        // A script.
        badge: 'unsupported',
      });
    });

    it('refuses a wildcard redirect URI, reports it with its client, and puts none in a client', async () => {
      const { file, report } = await converted(fixture);
      expect(JSON.stringify(file)).not.toContain('*');

      expect(
        lineOf(reportOfClient(report, 'web-app').lines, 'redirectUris[3]')
      ).toMatchObject({
        status: 'needs-operator',
        value: 'https://preview.acme.example/*',
      });

      // The only redirect URI of this one, so the client is left out, and the report says so.
      const spa = reportOfClient(report, 'legacy-spa');
      expect(spa.converted).toBe(false);
      expect(lineOf(spa.lines, 'redirectUris[0]').status).toBe(
        'needs-operator'
      );
      expect(lineOf(spa.lines, 'standardFlowEnabled').status).toBe(
        'needs-operator'
      );
      expect(
        spa.lines.filter((line) => ['mapped', 'changed'].includes(line.status))
      ).toEqual([]);
    });

    it('says what became of what has no place in the file', async () => {
      const { report } = await converted(fixture);
      const status = (client: string, element: string) =>
        lineOf(reportOfClient(report, client).lines, element).status;

      // The grants OAuth 2.1 has not, and front-channel logout.
      expect(status('web-app', 'implicitFlowEnabled')).toBe('dropped');
      expect(status('orders', 'directAccessGrantsEnabled')).toBe('dropped');
      expect(status('web-app', 'frontchannelLogout')).toBe('dropped');
      // PKCE, which the app must start to send.
      expect(
        status('web-app', 'attributes["pkce.code.challenge.method"]')
      ).toBe('mapped');
      expect(status('orders', 'attributes["pkce.code.challenge.method"]')).toBe(
        'changed'
      );
      expect(
        status('billing', 'attributes["pkce.code.challenge.method"]')
      ).toBe('changed');
      // An algorithm QAuth does not sign ID tokens with.
      expect(
        status('billing', 'attributes["id.token.signed.response.alg"]')
      ).toBe('changed');
      // What the report says of a provider, beside its entry in the file.
      expect(lineOf(report.realm, 'identityProviders["partner"]').status).toBe(
        'changed'
      );
      expect(
        lineOf(report.realm, 'identityProviders["partner"].redirectUri')
      ).toMatchObject({
        status: 'needs-operator',
        value: 'https://<realm host>/upstream/oidc_partner/callback',
      });
      expect(
        lineOf(report.realm, 'identityProviderMappers["partner/department"]')
          .status
      ).toBe('changed');
      // What the realm holds for one client is among the client's lines.
      expect(status('orders', 'serviceAccount.roles')).toBe('needs-operator');
      expect(status('web-app', 'clientScopeMappings')).toBe('dropped');

      // Clients QAuth cannot hold as they are.
      const refused = {
        gateway: ['clientAuthenticatorType', 'unsupported'],
        scanner: ['clientAuthenticatorType', 'unsupported'],
        'stock-api': ['bearerOnly', 'needs-operator'],
        'https://hr.acme.example/saml/metadata': ['protocol', 'unsupported'],
        retired: ['enabled', 'needs-operator'],
      };
      for (const [client, [element, expected]] of Object.entries(refused)) {
        expect(reportOfClient(report, client).converted, client).toBe(false);
        expect(status(client, element as string), client).toBe(expected);
      }
      // Its sign-in for people is converted, its authorization services are not.
      expect(reportOfClient(report, 'documents').converted).toBe(true);
      expect(status('documents', 'authorizationServicesEnabled')).toBe(
        'unsupported'
      );
    });

    it('converts the roles and the groups, with composites expanded and the tree flat (#1338)', async () => {
      const { file, report } = await converted(fixture);
      const described = version.startsWith('26')
        ? { description: 'Everyone who works at Acme.' }
        : {};
      // In the format's own order.
      expect(file['roles']).toEqual([
        { role: 'auditor' },
        { role: 'customer', description: 'Buys from Acme.' },
        { role: 'director', description: 'Runs Acme.' },
        { role: 'manager', description: 'Leads a team.' },
        { role: 'approve', client_id: 'orders' },
        { role: 'manage', client_id: 'orders' },
        { role: 'staff', description: 'Works at Acme.' },
      ]);
      expect(file['groups']).toEqual([
        { group: 'customers', default: true, attributes: { tier: 'standard' } },
        {
          group: 'default-roles',
          description: 'The default roles of the realm in Keycloak.',
          default: true,
          roles: [{ role: 'customer' }],
        },
        {
          group: 'staff',
          ...described,
          attributes: { department: 'operations' },
          roles: [{ role: 'staff' }],
        },
        {
          group: 'staff:admins',
          roles: [
            { role: 'manager' },
            { role: 'approve', client_id: 'orders' },
            { role: 'staff' },
          ],
        },
      ]);

      // Each composite and each flattened group has a line that says so.
      expect(lineOf(report.realm, 'roles.realm["director"]')).toMatchObject({
        status: 'changed',
        value: 'auditor, manager, orders/approve, staff',
      });
      expect(
        lineOf(reportOfClient(report, 'orders').lines, 'roles["manage"]')
      ).toMatchObject({
        status: 'changed',
        value: 'orders/approve',
      });
      for (const [path, name] of [
        ['/staff', 'staff'],
        ['/staff/admins', 'staff:admins'],
      ]) {
        expect(lineOf(report.realm, `groups["${path}"]`)).toMatchObject({
          status: 'changed',
          target: `groups["${name}"]`,
        });
      }
      expect(lineOf(report.realm, 'defaultRole').status).toBe('changed');
      expect(lineOf(report.realm, 'defaultGroups["/customers"]').status).toBe(
        'mapped'
      );
      // Its client is an API that only checks tokens, which is no client in QAuth.
      expect(
        lineOf(reportOfClient(report, 'stock-api').lines, 'roles["read"]')
          .status
      ).toBe('needs-operator');
    });

    it('leaves each person the roles they have in Keycloak (#1338)', async () => {
      const { convertKeycloakRealm } = await import('./keycloak/convert');
      const { readKeycloakExport } = await import('./keycloak/read-export');
      const source = await readKeycloakExport(join(FIXTURES, fixture), 'acme');
      const { file, assignmentsOf } = await convertKeycloakRealm(source);

      const people = peopleOf(fixture);
      expect(people.length).toBeGreaterThanOrEqual(2);
      for (const [name, person, federated] of people) {
        const { roles, groups } = assignmentsOf(person, { federated });
        const carried = (file.groups ?? [])
          .filter(({ group }) => groups.includes(group))
          .flatMap((group) => group.roles ?? []);
        const held = [...roles, ...carried].map(({ role, client_id }) =>
          client_id === undefined ? role : `${client_id}/${role}`
        );
        expect([...new Set(held)].sort(), name).toEqual(EFFECTIVE_ROLES[name]);
      }
    });

    it('writes a record for each person, whose hash verifies their password (#1341)', async () => {
      const { report, users } = await converted(fixture);
      const people = textsOf(fixture)
        .flatMap(
          (text) => [JSON.parse(text)].flat() as Record<string, unknown>[]
        )
        .filter((document) => document['realm'] === 'acme')
        .flatMap(
          (document) => (document['users'] ?? []) as Record<string, unknown>[]
        )
        .filter((user) => user['serviceAccountClientId'] === undefined);
      expect(users).toEqual(
        people.map((user) => ({
          email: user['email'],
          identity_proved: user['emailVerified'],
          password_hash: expect.stringMatching(/^\$/),
          source_subject: user['id'],
          id: user['id'],
          first_name: user['firstName'],
          last_name: user['lastName'],
          ...PEOPLE[user['username'] as string],
        }))
      );
      for (const [index, { username }] of (
        people as { username: string }[]
      ).entries()) {
        const hash = users[index]?.password_hash as string;
        await expect(
          verifies(hash, `fixture-only-password-${username}`)
        ).resolves.toBe(true);
        await expect(verifies(hash, 'fixture-only-password')).resolves.toBe(
          false
        );
      }
      expect(
        users.map(
          ({ password_hash }) =>
            /^\$([a-z0-9-]+)\$/.exec(password_hash ?? '')?.[1]
        )
      ).toEqual(HASHES[fixture]);
      expect(lineOf(report.realm, 'users')).toMatchObject({
        status: 'mapped',
        value: 2,
        target: 'users.jsonl',
      });
      expect(
        lineOf(report.realm, 'users.serviceAccountClientId')
      ).toMatchObject({
        status: 'dropped',
        value: 2,
      });
    });

    it("skips Keycloak's own clients, with a line for each", async () => {
      const { file, report } = await converted(fixture);
      const own = [
        'account',
        'account-console',
        'admin-cli',
        'broker',
        'realm-management',
        'security-admin-console',
        ...(version.startsWith('26') ? ['admin-permissions'] : []),
      ];
      for (const id of own) {
        expect(file.clients.map((entry) => entry['client_id'])).not.toContain(
          id
        );
        expect(reportOfClient(report, id)).toMatchObject({
          converted: false,
          lines: [{ element: 'clientId', status: 'dropped' }],
        });
      }
    });

    // Written out in each release's own way: 26 has `hideOnLogin`, 24 and 25 a setting in `config`.
    it('writes the identity provider with its mapper, and the field that writes', async () => {
      const { file } = await converted(fixture);
      expect(file['identityProviders']).toEqual([
        {
          alias: 'partner',
          display_name: 'partner',
          order: 2,
          hidden: true,
          enabled: true,
          marks_verified: true,
          issuer: 'https://login.partner.example',
          client_id: 'acme-at-partner',
          token_endpoint_auth_method: 'client_secret_post',
          scopes: ['email', 'openid'],
          fetch_userinfo: true,
          mappers: [
            {
              name: 'department',
              definition: { claim: ['department'], attribute: 'department' },
            },
          ],
        },
      ]);
      const { userProfile } = file['policies'] as {
        userProfile: { fields: { name: string }[] };
      };
      expect(userProfile.fields.map(({ name }) => name)).toContain(
        'department'
      );
    });

    it('copies no secret, and names each one an app or a server needs', async () => {
      const { everything, report, users } = await converted(fixture);
      const secrets = textsOf(fixture).flatMap((text) =>
        secretsOf(JSON.parse(text))
      );
      // Five clients, the SMTP server, the identity provider and a key provider hold one.
      expect(secrets.length).toBeGreaterThanOrEqual(8);
      for (const secret of secrets) expect(everything).not.toContain(secret);
      // Nor any other made-up secret: password hashes, private keys, LDAP and SMS credentials.
      expect(textsOf(fixture).join('')).toContain(
        'fixture-only-realm-private-key'
      );
      expect(everything).not.toContain('fixture-only-');
      // The hashes, and their salts, are in the users file alone.
      const hashed = users.flatMap(({ password_hash }) =>
        (password_hash ?? '').split('$').slice(-2)
      );
      expect(hashed).toHaveLength(4);
      for (const text of hashed) expect(everything).not.toContain(text);

      for (const [client, element] of [
        ['orders', 'secret'],
        ['documents', 'secret'],
      ] as const) {
        expect(
          lineOf(reportOfClient(report, client).lines, element).status
        ).toBe('needs-secret');
      }
      expect(lineOf(report.realm, 'smtpServer.password').status).toBe(
        'needs-secret'
      );
      expect(
        lineOf(report.realm, 'identityProviders["partner"].config.clientSecret')
          .status
      ).toBe('needs-secret');
    });

    it('names no person', async () => {
      const { everything } = await converted(fixture);
      for (const word of ['jane', 'omar', 'lena', 'Doe', 'Khan']) {
        expect(everything).not.toContain(word);
      }
    });

    it('counts its lines, has no line it cannot explain, and leaves one setting unknown', async () => {
      const { report } = await converted(fixture);
      expect(report.source).toEqual({
        realm: 'acme',
        keycloakVersion: version,
        export: 'full',
      });
      const lines = [
        ...report.realm,
        ...report.clients.flatMap((client) => client.lines),
      ];
      for (const [status, count] of Object.entries(report.summary)) {
        expect(lines.filter((line) => line.status === status)).toHaveLength(
          count
        );
      }
      expect(lines.filter((line) => line.detail.trim() === '')).toEqual([]);
      const unknown = lines.filter((line) =>
        line.detail.includes('does not know this setting')
      );
      expect(unknown.map((line) => line.element)).toEqual([
        'attributes["acme.support.plan"]',
      ]);
    });

    it('writes the same lines as Markdown, by client, what needs a hand first', async () => {
      const { report, markdown } = await converted(fixture);
      const rows = markdown
        .split('\n')
        .filter((row) =>
          /^\| (needs-|unsupported|changed|mapped|dropped)/.test(row)
        );
      const count =
        report.realm.length +
        report.clients.flatMap((client) => client.lines).length;
      // One table of the statuses, then every line.
      expect(rows).toHaveLength(Object.keys(report.summary).length + count);

      const orders =
        markdown.split('### ').find((part) => part.startsWith('`orders`')) ??
        '';
      expect(orders).toContain('In `realm.json`.');
      expect(orders.indexOf('| needs-operator |')).toBeLessThan(
        orders.indexOf('| mapped |')
      );
      expect(markdown).toContain(
        '([#409](https://github.com/qauth-labs/qauth/issues/409))'
      );
    });
  }
);

describe('qauth migrate keycloak, on a partial export of the admin console', () => {
  it('reports the missing users and the masked secrets', async () => {
    const { report, markdown, file } = await converted(PARTIAL);
    expect(report.source.export).toBe('partial');
    expect(lineOf(report.realm, 'users')).toMatchObject({
      status: 'needs-operator',
    });
    expect(lineOf(report.realm, 'users').detail).toContain('kc.sh export');
    for (const line of [
      lineOf(reportOfClient(report, 'orders').lines, 'secret'),
      lineOf(report.realm, 'smtpServer.password'),
      lineOf(report.realm, 'identityProviders["partner"].config.clientSecret'),
    ]) {
      expect(line.status).toBe('needs-secret');
      expect(line.detail).toContain('The export masks it.');
    }
    expect(markdown).toContain(
      'It holds no users, and its secrets are masked.'
    );
    expect(JSON.stringify(file)).not.toContain('**********');
  });

  it('says so on the terminal, and converts the same clients as the full export', async () => {
    const out = join(newDirectory(), 'out');
    const run = await migrate([
      join(FIXTURES, PARTIAL),
      '--realm',
      'acme',
      '--out',
      out,
    ]);
    expect(run.stdout).toContain('partial');
    const full = await converted('keycloak-26.json');
    expect(JSON.parse(readFileSync(join(out, 'realm.json'), 'utf8'))).toEqual(
      full.file
    );
  });
});

describe('qauth migrate keycloak, the command', () => {
  const FULL = join(FIXTURES, 'keycloak-26.json');

  it('exits 5 with --strict when something is unsupported or needs the operator, once it wrote the files', async () => {
    const out = newDirectory();
    const run = await migrate([
      FULL,
      '--realm',
      'acme',
      '--out',
      out,
      '--strict',
    ]);
    expect(run.code).toBe(EXIT.incomplete);
    expect(readdirSync(out).sort()).toEqual(FILES);
  });

  it('exits 0 with --strict when nothing is', async () => {
    const path = join(newDirectory(), 'export.json');
    writeFileSync(
      path,
      JSON.stringify({
        realm: 'small',
        accessTokenLifespan: 300,
        clients: [{ clientId: 'account' }],
        components: {
          'org.keycloak.keys.KeyProvider': [
            { name: 'rsa', config: { privateKey: ['fixture-only-key'] } },
          ],
        },
        keycloakVersion: '26.8.2',
      })
    );
    const out = join(newDirectory(), 'out');
    const run = await migrate([
      path,
      '--realm',
      'small',
      '--out',
      out,
      '--strict',
    ]);
    expect(run.code, run.stderr).toBe(EXIT.ok);
  });

  it('exits 5 with --strict when a client looks as if it registered itself (#1872)', async () => {
    const id = '5b0c1f0e-2f2c-4a55-9d0e-6b8f1f1f7a11';
    const codeFor = async (clientId: string) => {
      const path = join(newDirectory(), 'export.json');
      writeFileSync(
        path,
        JSON.stringify({
          realm: 'small',
          clients: [
            {
              id,
              clientId,
              publicClient: true,
              redirectUris: ['https://app.example/cb'],
              defaultClientScopes: [],
              optionalClientScopes: [],
            },
          ],
          components: {
            'org.keycloak.keys.KeyProvider': [
              { name: 'rsa', config: { privateKey: ['fixture-only-key'] } },
            ],
          },
        })
      );
      const out = join(newDirectory(), 'out');
      const run = await migrate([
        path,
        '--realm',
        'small',
        '--out',
        out,
        '--strict',
      ]);
      return run.code;
    };
    expect(await codeFor('app')).toBe(EXIT.ok);
    expect(await codeFor(id)).toBe(EXIT.incomplete);
  });

  it('writes an address that no file may hold in none of its files (#1872)', async () => {
    const secret = 'fixture-only-mail-password';
    const path = join(newDirectory(), 'export.json');
    writeFileSync(
      path,
      JSON.stringify({
        realm: 'small',
        smtpServer: { host: 'smtp.example.com', password: secret },
        clients: [
          {
            clientId: 'app',
            publicClient: true,
            redirectUris: [
              'https://app.example/cb',
              'https://me:fixture-only-login@app.example/first',
              `https://app.example/second?key=${secret}`,
            ],
          },
        ],
      })
    );
    const out = join(newDirectory(), 'out');
    const run = await migrate([path, '--realm', 'small', '--out', out]);
    expect(run.code, run.stderr).toBe(EXIT.ok);
    const files = ['realm.json', 'report.json', 'report.md'];
    expect(readdirSync(out).sort()).toEqual(files);
    const texts = files.map((name) => readFileSync(join(out, name), 'utf8'));
    for (const text of [...texts, run.stdout, run.stderr]) {
      expect(text).not.toMatch(/fixture-only|app\.example\/(?:first|second)/);
    }
    // The client's part comes after the realm's, and says less.
    const [realmPart, clientPart] = (texts[2] ?? '').split('## Clients');
    expect(realmPart).toContain('clients["app"].redirectUris[2]');
    expect(realmPart).toContain('holds a secret of the export');
    expect(clientPart).toContain('The value was withheld');
    expect(clientPart).not.toContain('a secret of the export');
  });

  it.each(FILES)(
    'replaces no %s, and writes no file beside it',
    async (name) => {
      const out = newDirectory();
      writeFileSync(join(out, name), 'edited by hand');
      const run = await migrate([FULL, '--realm', 'acme', '--out', out]);
      expect(run.code).toBe(EXIT.error);
      expect(run.stderr).toContain('is there already');
      expect(readFileSync(join(out, name), 'utf8')).toBe('edited by hand');
      expect(readdirSync(out)).toEqual([name]);
    }
  );

  it('lets nobody else read the users file, and says that it holds hashes', async () => {
    const out = join(newDirectory(), 'out');
    const { stdout } = await migrate([FULL, '--realm', 'acme', '--out', out]);
    expect(statSync(join(out, 'users.jsonl')).mode & 0o777).toBe(0o600);
    expect(stdout).toContain('People in users.jsonl: 2 of 2.');
    expect(stdout).toContain(
      'holds the hashes of their passwords and the keys of their authenticator apps'
    );
  });

  it('writes no users file when nobody can be imported, and says so', async () => {
    const path = join(newDirectory(), 'export.json');
    writeFileSync(
      path,
      JSON.stringify({
        realm: 'small',
        clients: [],
        users: [{ username: 'jane' }],
      })
    );
    const out = join(newDirectory(), 'out');
    const run = await migrate([path, '--realm', 'small', '--out', out]);
    expect(run.code, run.stderr).toBe(EXIT.ok);
    expect(existsSync(join(out, 'users.jsonl'))).toBe(false);
    expect(run.stdout).toContain('People in users.jsonl: 0 of 1.');
  });

  it('writes no id with --new-ids, and keeps the one in Keycloak as the source subject', async () => {
    const kept = await converted('keycloak-26.json');
    const { users, report } = await converted('keycloak-26.json', '--new-ids');
    expect(users).toEqual(
      kept.users.map((user) => ({ ...user, id: undefined }))
    );
    expect(users.filter((user) => 'id' in user)).toEqual([]);
    expect(users.map((user) => user.source_subject)).toEqual(
      kept.users.map((user) => user.id)
    );
    expect(lineOf(report.realm, 'users')).toMatchObject({
      status: 'changed',
      value: 2,
    });
  });

  it('writes the padding of --keycloak-max-padding-length into each PBKDF2 hash', async () => {
    const { users } = await converted(
      'keycloak-26.json',
      '--keycloak-max-padding-length',
      '14'
    );
    expect(
      users.map(({ password_hash }) => password_hash?.split('$').slice(1, -2))
    ).toEqual([
      ['argon2id', 'v=19', 'm=7168,t=5,p=1'],
      ['pbkdf2-sha256', 'i=27500,pad=14'],
    ]);
  });

  it.each(['', '-1', '14.5', '1e3', 'fips', '1025'])(
    'refuses %j as a padding length',
    async (length) => {
      const out = join(newDirectory(), 'out');
      const flag = `--keycloak-max-padding-length=${length}`;
      const run = await migrate([FULL, '--realm', 'acme', '--out', out, flag]);
      expect(run.code).toBe(EXIT.usage);
      expect(run.stderr).toContain('--keycloak-max-padding-length');
      expect(existsSync(out)).toBe(false);
    }
  );

  it('names the realms of an export that does not hold the one asked for', async () => {
    for (const path of [FULL, join(FIXTURES, 'keycloak-25')]) {
      const run = await migrate([
        path,
        '--realm',
        'other',
        '--out',
        newDirectory(),
      ]);
      expect(run.code).toBe(EXIT.error);
      expect(run.stderr).toContain('Its realms: ');
      expect(run.stderr).toContain('acme');
      expect(run.stderr).toContain('master');
    }
  });

  it('refuses a file it cannot read, and quotes nothing of it', async () => {
    const directory = newDirectory();
    const at = (name: string, content: string): string => {
      const path = join(directory, name);
      writeFileSync(path, content);
      return path;
    };
    const cases: [path: string, message: string][] = [
      [join(directory, 'missing.json'), 'could not be read'],
      [
        at(
          'broken.json',
          '{"realm":"acme","smtpServer":{"password":"s3cret" x}}'
        ),
        'is not JSON',
      ],
      [at('other.json', '{"name":"acme"}'), 'holds no realm'],
      [
        at(
          'typed.json',
          '{"realm":"acme","clients":[{"clientId":"a","secret":{"s3cret":1}}]}'
        ),
        'clients.0.secret',
      ],
      [
        join(FIXTURES, 'keycloak-25', 'acme-users-0.json'),
        'give the directory of the export',
      ],
    ];
    for (const [path, message] of cases) {
      const out = join(newDirectory(), 'out');
      const run = await migrate([path, '--realm', 'acme', '--out', out]);
      expect(run.code, path).toBe(EXIT.error);
      expect(run.stderr).toContain(message);
      expect(run.stderr).not.toContain('s3cret');
    }
  });

  it('asks for what it needs', async () => {
    for (const [args, message] of [
      [[], 'Give the Keycloak export.'],
      [[FULL], "Give the realm's name in Keycloak: --realm."],
      [[FULL, '--realm', 'acme'], 'Give the directory to write to: --out.'],
    ] as const) {
      const run = await migrate(args);
      expect(run.code).toBe(EXIT.usage);
      expect(run.stderr).toContain(message);
    }
  });
});

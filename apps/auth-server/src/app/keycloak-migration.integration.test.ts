import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createFakeProvider,
  type FakeProvider,
  sealUpstreamOidcConfig,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import {
  CEREMONY_PAGE_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  answerInteractionStep,
  CookieJar,
  decodeHtmlEntities,
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  provisionRealmKeys,
  readInteractionStep,
  REQUIRED_TEST_ENVIRONMENT,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { fakeProviderEgress } from '../testing/fake-provider-egress';
import { KEYCLOAK_EXPORTS, peopleOf } from '../testing/keycloak-export';
import {
  approveRequest,
  bootServerWithCli,
  eventually,
  filedApprovalId,
  humanApprover,
  operatorServiceAccount,
  type ServerWithCli,
} from '../testing/qauth-cli';
import { runUserImport } from '../testing/user-import';

/**
 * A KEYCLOAK REALM MIGRATED END TO END (#1344), with a real Postgres and
 * Redis, on the export of a real Keycloak 26 that `cli:keycloak-sample` made
 * (`apps/cli/fixtures/keycloak/sample-realm`). It goes the way of the guide,
 * "Convert a Keycloak realm" of `operate/realm-file.md`: `qauth migrate
 * keycloak`, `qauth realm diff`, `qauth realm import` part by part, each
 * approved by a human admin, and `db:import-users` on the file of people.
 *
 * - The report equals the golden file beside the export.
 * - Everybody with a password signs in to the realm's own app with it, by the
 *   authorization code flow with PKCE, keeps their Keycloak id as `sub` and
 *   their roles and groups, and has an Argon2id hash of the server's cost
 *   afterwards. Whoever had an authenticator app is asked for its code.
 * - Whoever is linked to the identity provider signs in through it, one of them
 *   without a password.
 * - A disabled person stays out, and nobody the report left out has an account.
 *
 * One migration serves every test. The realm file holds the identity provider
 * (#1339) but not its client secret, which no file does: the suite sets that as
 * the guide tells an operator to.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const SAMPLE = 'sample-realm/export.json';
const GOLDEN_REPORT = join(KEYCLOAK_EXPORTS, 'sample-realm', 'report.json');

/** The realm the export goes to. */
const HOST = 'login.acme.example';
const ISSUER = `https://${HOST}`;
/** The export's single-page app. */
const APP = 'web-app';
const REDIRECT_URI = 'https://app.acme.example/callback';

/** The parts the guide imports a converted file in, in its order. */
const PARTS = [
  'policies',
  'clients',
  'scopes',
  'roles',
  'groups',
  'mappers',
  'identityProviders',
] as const;

const ARGON2ID = '$argon2id$v=19$m=7168,t=5,p=1$';
/** Who signs in with a password, and how the hash of it that Keycloak made begins. */
const HASHED = [
  ['ada', ARGON2ID],
  ['boris', '$pbkdf2-sha256$i=27500$'],
  ['chen', '$pbkdf2-sha512$i=210000$'],
  ['dana', '$pbkdf2-sha1$i=20000$'],
  ['farid', ARGON2ID],
  ['tara', ARGON2ID],
] as const;
/** Who is linked to the identity provider: the second one has no password. */
const LINKED = ['farid', 'gina'] as const;
const DISABLED = 'hugo';
/** Has no address. */
const LEFT_OUT = 'ines';
/** Everybody the import makes an account for, in the order of the export. */
const IMPORTED = [
  'ada',
  'boris',
  'chen',
  'dana',
  'farid',
  'gina',
  DISABLED,
  'tara',
];

/**
 * The realm roles and the groups in a person's token. A role within a composite
 * one, a role of a group and the groups above a group are in it too.
 */
const ACCESS: Readonly<Record<string, { roles: string[]; groups: string[] }>> =
  {
    ada: {
      roles: ['customer', 'manager', 'staff'],
      groups: ['default-roles', 'staff', 'staff:admins'],
    },
    boris: { roles: ['customer', 'staff'], groups: ['default-roles', 'staff'] },
    chen: {
      roles: ['customer', 'manager', 'staff'],
      groups: ['default-roles'],
    },
  };
const DEFAULT_ACCESS = { roles: ['customer'], groups: ['default-roles'] };

/** Who has an authenticator app, and the key it holds. */
const WITH_APP = 'tara';
const APP_KEY = 'fixture-only-otp-key';

/** What the server writes at its default cost. */
const SERVER_ARGON2ID = /^\$argon2id\$v=19\$m=65536,t=3,p=4\$/;

const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const TOTP = stepUrn('totp');

/** The export's identity provider, and the name it has in QAuth. */
const PROVIDER = 'oidc_corp';
const { identityProviders } = JSON.parse(
  readFileSync(join(KEYCLOAK_EXPORTS, SAMPLE), 'utf8')
) as {
  readonly identityProviders: readonly [
    {
      readonly config: Readonly<
        Record<'issuer' | 'clientId' | 'clientSecret', string>
      >;
    },
  ];
};
/** The registration Keycloak had there, which QAuth takes over. */
const REGISTRATION = identityProviders[0].config;

const passwordOf = (name: string) => `fixture-only-password-${name}`;
const addressOf = (name: string) => `${name}@acme.example`;

/** The code the authenticator app holding `key` shows in the 30 seconds `step` (RFC 6238). */
function codeOf(key: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1', key).update(counter).digest();
  const offset = mac.readUInt8(19) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(
    6,
    '0'
  );
}

describe('a Keycloak realm, migrated end to end (#1344, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let server: ServerWithCli | undefined;
  let provider: FakeProvider;
  let dockerUp = false;
  let realmId = '';
  /** What `qauth migrate keycloak` wrote. */
  let converted = '';
  /** The report of `db:import-users`, one entry per record. */
  let imported: readonly unknown[] = [];

  const app = (): FastifyInstance => {
    if (server === undefined) throw new Error('server not booted');
    return server.booted.app;
  };

  /** Each person's id in Keycloak, by their name there. */
  const idOf = Object.fromEntries(
    peopleOf(SAMPLE).map(([name, person]) => [name, person.id])
  ) as Readonly<Record<string, string>>;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    provider = await createFakeProvider({ issuer: REGISTRATION.issuer });
    provider.register({
      clientId: REGISTRATION.clientId,
      method: 'client_secret_basic',
      clientSecret: REGISTRATION.clientSecret,
      redirectUris: [`${ISSUER}/upstream/${PROVIDER}/callback`],
    });
    server = await bootServerWithCli(
      infra,
      await generateJwtPem(),
      {
        // Every sign-in of the suite comes from one address.
        AUTHORIZE_RATE_LIMIT: '10000',
        AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
        TOKEN_RATE_LIMIT: '10000',
        TOKEN_RATE_LIMIT_LENIENT: '10000',
      },
      { egressClientFactory: fakeProviderEgress([provider]) }
    );
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name: 'acme', issuer: ISSUER, enabled: true },
      HOST
    );
    realmId = realm.id;
    await provisionRealmKeys(app(), 'acme');
    converted = await convert(server);
    await importRealm(server);
    await setProviderSecret();
    imported = await importPeople(infra.postgres.connectionString);
  }, 300_000);

  afterAll(async () => {
    await server?.booted.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  // ── The migration, as the guide does it ──────────────────────────────────

  /** `qauth migrate keycloak`: answers the directory it wrote. */
  async function convert(cli: ServerWithCli): Promise<string> {
    const out = join(mkdtempSync(join(tmpdir(), 'qauth-migration-')), 'acme');
    const source = join(KEYCLOAK_EXPORTS, SAMPLE);
    const run = await cli.run(
      ['migrate', 'keycloak', source, '--realm', 'acme', '--out', out],
      {}
    );
    expect(run.code, run.stderr).toBe(0);
    return out;
  }

  /** Plan the whole file, then import it part by part, until the plan is empty. */
  async function importRealm(cli: ServerWithCli): Promise<void> {
    const operator = await operatorServiceAccount(
      app(),
      realmId,
      'security-admin'
    );
    const approver = await humanApprover(app(), realmId);
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    const factor = createTestApprovalFactor();
    const path = join(converted, 'realm.json');
    const file = JSON.parse(readFileSync(path, 'utf8')) as Record<
      string,
      unknown
    >;
    const diff = [
      'realm',
      'diff',
      '--realm',
      realmId,
      '--file',
      path,
      '--exit-code',
    ];

    const planned = await cli.run(diff, operator.env);
    // 4: the realm is not what the file says, yet.
    expect(planned.code, planned.stderr).toBe(4);
    expect(planned.stdout).toContain(`Import plan for realm ${realmId}`);

    for (const part of PARTS) {
      const partPath = join(converted, `${part}.json`);
      writeFileSync(
        partPath,
        JSON.stringify({ realm: file['realm'], [part]: file[part] })
      );
      const importing = cli.start(
        [
          'realm',
          'import',
          '--realm',
          realmId,
          '--file',
          partPath,
          '--wait',
          '--print-secrets',
        ],
        operator.env
      );
      // A part that changes nothing of the realm's security needs no approval.
      let ended = false;
      const done = importing.done.finally(() => {
        ended = true;
      });
      const filed = () => importing.stdout().includes('Approve it at: ');
      await eventually(() => ended || filed(), `the import of the ${part}`);
      if (filed()) {
        const approvalId = filedApprovalId(importing.stdout());
        const approval = await approveRequest(
          app(),
          factor,
          realmId,
          approvalId,
          approver
        );
        expect(approval.status).toBe('approved');
      }
      expect(await done, `${part}: ${importing.stderr()}`).toBe(0);
      expect(importing.stdout()).toContain('Applied plan ');
    }

    const after = await cli.run(diff, operator.env);
    expect(after.code, `${after.stdout}${after.stderr}`).toBe(0);
    expect(after.stdout).toContain('No change: the file matches the realm.');
  }

  /**
   * The client secret of the identity provider the import made, as an admin sets
   * it: the settings it is sealed with are the ones the realm file brought.
   */
  async function setProviderSecret(): Promise<void> {
    const providers = app().repositories.realmUpstreamProviders;
    const imported = await providers.find(realmId, PROVIDER);
    if (imported === undefined)
      throw new Error('the import made no identity provider');
    expect(imported).toMatchObject({
      displayName: 'Acme Corp',
      hidden: false,
      enabled: true,
      marksVerified: true,
    });
    const settings = imported.config as {
      readonly clientAuthentication: Readonly<Record<string, unknown>>;
    };
    expect(settings.clientAuthentication).toEqual({
      method: 'client_secret_basic',
    });
    await providers.update(realmId, PROVIDER, {
      config: await sealUpstreamOidcConfig(
        app().signer,
        { realmId, providerId: PROVIDER, caller: 'api' },
        {
          ...settings,
          clientAuthentication: {
            ...settings.clientAuthentication,
            clientSecret: REGISTRATION.clientSecret,
          },
        }
      ),
    });
  }

  /** `db:import-users` on the file of people, on a host that has the server's keys. */
  async function importPeople(
    databaseUrl: string
  ): Promise<readonly unknown[]> {
    const records = readFileSync(join(converted, 'users.jsonl'), 'utf8')
      .trimEnd()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const run = await runUserImport(
      records,
      { DATABASE_URL: databaseUrl, KEK: REQUIRED_TEST_ENVIRONMENT['KEK'] },
      { flags: ['--realm=acme'] }
    );
    expect(run.code, run.output).toBe(0);
    return run.report;
  }

  // ── A person in a browser, on the realm's own host ───────────────────────

  /** Send as the browser holding `jar` does, on the pages of the realm. */
  const browse: NonNullable<
    Parameters<typeof answerInteractionStep>[3]
  > = async (jar, options) => {
    const cookie = jar.header();
    const response = await app().inject({
      ...options,
      headers: {
        ...options.headers,
        ...(cookie === undefined ? {} : { cookie }),
        // The harness writes the default realm's origin.
        ...(options.headers?.['origin'] === undefined
          ? {}
          : { origin: ISSUER }),
        host: HOST,
      },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  };

  type Answer = Readonly<Record<string, string | boolean>>;
  /** What to answer at each step, by its name; a function where it changes from one time to the next. */
  type Answers = Readonly<Record<string, Answer | (() => Answer)>>;
  /** What a person says at the steps after they have proved who they are. */
  const AFTERWARDS: Answers = {
    // Shown once, with the first sign-in with a second factor.
    [stepUrn('recovery_codes')]: { acknowledged: true },
    // An answer without a passkey declines the offer to add one.
    [stepUrn('webauthn_create')]: {},
    [stepUrn('consent')]: { decision: 'allow', remember: true },
  };
  /** What `name` says at the steps that ask for their Keycloak password. */
  const withPassword = (
    name: string,
    password = passwordOf(name)
  ): Answers => ({
    [IDENTIFIER]: { login_hint: addressOf(name) },
    [PASSWORD]: { password },
  });

  let lastStep = 0;
  /** The code the app shows. A code is taken once, and the next one is taken early. */
  const withApp: Answers = {
    [TOTP]: () => {
      lastStep = Math.max(Math.floor(Date.now() / 30_000), lastStep + 1);
      return { otp: codeOf(APP_KEY, lastStep) };
    },
  };
  /** Everything `name` has to say to sign in. */
  const signInAs = (name: string, password?: string): Answers => ({
    ...withPassword(name, password),
    ...(name === WITH_APP ? withApp : {}),
  });

  /**
   * Answer each step of the hosted pages from the page `location`, until the
   * browser is sent to the app: answers the URL it is sent to.
   *
   * @throws Error at a step `answers` does not name, and at a refused answer
   */
  async function toApp(
    jar: CookieJar,
    location: unknown,
    answers: Answers
  ): Promise<URL> {
    const known: Answers = { ...AFTERWARDS, ...answers };
    let at = new URL(String(location), ISSUER);
    while (at.origin === ISSUER) {
      expect(at.pathname.startsWith(CEREMONY_PAGE_PREFIX), at.href).toBe(true);
      const browser = {
        jar,
        interactionId: at.pathname.slice(CEREMONY_PAGE_PREFIX.length),
      };
      const { step } = await readInteractionStep(
        app(),
        browser.interactionId,
        browse
      );
      const said = known[step];
      if (said === undefined) throw new Error(`the sign-in goes on at ${step}`);
      const answer = typeof said === 'function' ? said() : said;
      const response = await answerInteractionStep(
        app(),
        browser,
        { type: step, ...answer },
        browse
      );
      expect(response.statusCode, response.body).toBe(200);
      const result = response.json<
        | { result: 'step'; interaction: { step: string; error?: string } }
        | { result: 'redirect'; location: string }
      >();
      if (result.result === 'redirect') at = new URL(result.location, ISSUER);
      else if (result.interaction.error !== undefined) {
        throw new Error(`refused at ${step}: ${result.interaction.error}`);
      }
    }
    return at;
  }

  /** The app's authorization request, and what it keeps to redeem the code. */
  function authorizationRequest(extra: Record<string, string> = {}) {
    const { verifier, challenge } = pkcePair();
    const parameters = new URLSearchParams({
      response_type: 'code',
      client_id: APP,
      redirect_uri: REDIRECT_URI,
      scope: 'openid profile email',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 'migration-state',
      ...extra,
    });
    return { url: `/oauth/authorize?${parameters.toString()}`, verifier };
  }

  /** The app redeems the code it was sent: the claims of the ID token. */
  async function redeem(
    callback: URL,
    verifier: string
  ): Promise<Record<string, unknown>> {
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
    expect(callback.searchParams.get('state')).toBe('migration-state');
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: {
        host: HOST,
        'content-type': 'application/x-www-form-urlencoded',
      },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: APP,
        redirect_uri: REDIRECT_URI,
        code: callback.searchParams.get('code') ?? '',
        code_verifier: verifier,
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return decodeJwtClaims(response.json<{ id_token: string }>().id_token);
  }

  /** Sign in to the app with `answers`, in a new browser: the claims of the ID token. */
  async function signIn(answers: Answers): Promise<Record<string, unknown>> {
    const jar = new CookieJar();
    const { url, verifier } = authorizationRequest();
    const asked = await browse(jar, { method: 'GET', url });
    expect(asked.statusCode, asked.body).toBe(302);
    return redeem(
      await toApp(jar, asked.headers['location'], answers),
      verifier
    );
  }

  /**
   * Sign in to the app through the identity provider, as the person `sub` is
   * there. QAuth gets no answer to a step that asks who they are, and the
   * provider names no address: only the link the import made finds the account.
   */
  async function signInThroughProvider(
    sub: string
  ): Promise<Record<string, unknown>> {
    const jar = new CookieJar();
    const { url, verifier } = authorizationRequest({
      qauth_upstream: PROVIDER,
    });
    const asked = await browse(jar, { method: 'GET', url });
    expect(asked.statusCode, asked.body).toBe(302);
    const start = new URL(String(asked.headers['location']), ISSUER);
    const waiting = await browse(jar, {
      method: 'GET',
      url: `${start.pathname}${start.search}`,
    });
    const link = /<a class="alt-action" href="([^"]+)"/.exec(waiting.body)?.[1];
    if (link === undefined)
      throw new Error(`no link to the provider: ${waiting.body}`);

    const answered = provider.authorize(new URL(decodeHtmlEntities(link)), {
      sub,
      claims: {},
    });
    expect(answered['error']).toBeUndefined();
    const back = await browse(jar, {
      method: 'GET',
      url: `/upstream/${PROVIDER}/callback?${new URLSearchParams(answered).toString()}`,
    });
    expect(back.statusCode, back.body).toBe(303);
    return redeem(await toApp(jar, back.headers['location'], {}), verifier);
  }

  /** The password hash the realm holds for `name`, and whose it is. */
  async function passwordRowOf(
    name: string
  ): Promise<{ user_id: string; hash: string } | undefined> {
    const { rows } = await app().dbPool.query<{
      user_id: string;
      hash: string;
    }>(
      `SELECT user_id, credential_data->>'password_hash' AS hash FROM user_credentials
        WHERE realm_id = $1 AND provider_type = 'password' AND external_sub = $2`,
      [realmId, addressOf(name)]
    );
    return rows[0];
  }

  // ── What came of it ──────────────────────────────────────────────────────

  it('writes the report of the golden file', () => {
    expect(readFileSync(join(converted, 'report.json'), 'utf8')).toBe(
      readFileSync(GOLDEN_REPORT, 'utf8')
    );
  });

  it('imports everybody but the person without an address, each under their Keycloak id', async () => {
    // Nothing they have was left out: an entry would name it.
    expect(imported).toEqual(
      IMPORTED.map((name, index) => ({
        line: index + 1,
        status: 'imported',
        source_subject: idOf[name],
        sub: idOf[name],
      }))
    );
    const { rows } = await app().dbPool.query<{ id: string; enabled: boolean }>(
      'SELECT id, enabled FROM users WHERE realm_id = $1 ORDER BY id',
      [realmId]
    );
    expect(rows).toEqual(
      IMPORTED.map((name) => ({
        id: idOf[name],
        enabled: name !== DISABLED,
      })).sort((a, b) => (String(a.id) < String(b.id) ? -1 : 1))
    );
    expect(idOf[LEFT_OUT]).toBeDefined();
  });

  it.each(HASHED)(
    'signs %s in with the password they had, and hashes it anew from %s',
    async (name, hashed) => {
      const before = await passwordRowOf(name);
      expect(before?.user_id).toBe(idOf[name]);
      expect(before?.hash.slice(0, hashed.length)).toBe(hashed);
      expect(before?.hash).not.toMatch(SERVER_ARGON2ID);

      await expect(
        signIn(signInAs(name, 'fixture-only-password'))
      ).rejects.toThrow(`refused at ${PASSWORD}: invalid_credentials`);
      expect((await passwordRowOf(name))?.hash).toBe(before?.hash);

      const claims = await signIn(signInAs(name));
      // The mappers of the app came along, and what each person may do.
      expect(claims).toMatchObject({
        iss: ISSUER,
        sub: idOf[name],
        tenant: 'acme',
        ...(ACCESS[name] ?? DEFAULT_ACCESS),
      });
      const after = await passwordRowOf(name);
      expect(after?.hash).toMatch(SERVER_ARGON2ID);

      // The new hash is of the same password.
      expect((await signIn(signInAs(name)))['sub']).toBe(idOf[name]);
      expect((await passwordRowOf(name))?.hash).toBe(after?.hash);
    }
  );

  it('asks for the code of the authenticator app, which the password alone does not replace', async () => {
    await expect(signIn(withPassword(WITH_APP))).rejects.toThrow(
      `the sign-in goes on at ${TOTP}`
    );
  });

  it('keeps a person out who is disabled in Keycloak', async () => {
    expect((await passwordRowOf(DISABLED))?.user_id).toBe(idOf[DISABLED]);
    await expect(signIn(signInAs(DISABLED))).rejects.toThrow(
      `refused at ${PASSWORD}: invalid_credentials`
    );
  });

  it.each(LINKED)(
    'signs %s in through the identity provider, to their account',
    async (name) => {
      const person = peopleOf(SAMPLE).find(
        ([username]) => username === name
      )?.[1] as {
        readonly federatedIdentities?: readonly { readonly userId: string }[];
      };
      const sub = person.federatedIdentities?.[0]?.userId ?? '';
      expect(sub).not.toBe('');
      expect(await signInThroughProvider(sub)).toMatchObject({
        sub: idOf[name],
        tenant: 'acme',
        ...DEFAULT_ACCESS,
      });
    }
  );
});

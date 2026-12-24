import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  type LocalHttpsFixture,
  startLocalHttpsFixture,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  createFakeProvider,
  type FakeProvider,
  sealUpstreamOidcConfig,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import { CEREMONY_PAGE_PREFIX, stepUrn } from '@qauth-labs/shared-interaction-contract';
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
  startE2eInfrastructure,
} from '../testing/e2e-harness';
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
 *   authorization code flow with PKCE, keeps their Keycloak id as `sub`, and
 *   has an Argon2id hash of the server's cost afterwards.
 * - The person linked to the identity provider signs in through it.
 * - A disabled person stays out, and nobody the report left out has an account.
 *
 * One migration serves every test. What the route does not do yet, the suite
 * does by hand or states as it is, and names the issue that changes it: the
 * identity provider (#1339), and the links, second factors, roles and groups of
 * people (#1343).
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
const PARTS = ['policies', 'clients', 'scopes', 'roles', 'groups', 'mappers'] as const;

/** Who has a password, and how the hash of it that Keycloak made begins. */
const HASHED = [
  ['ada', '$argon2id$v=19$m=7168,t=5,p=1$'],
  ['boris', '$pbkdf2-sha256$i=27500$'],
  ['chen', '$pbkdf2-sha512$i=210000$'],
  ['dana', '$pbkdf2-sha1$i=20000$'],
  // Has an authenticator app in Keycloak, which is not carried over yet: the
  // password alone signs in (#1343).
  ['tara', '$argon2id$v=19$m=7168,t=5,p=1$'],
  ['farid', '$argon2id$v=19$m=7168,t=5,p=1$'],
] as const;
const DISABLED = 'hugo';
/** Without a password (#1343), and without an address. */
const LEFT_OUT = ['gina', 'ines'];

/** What the server writes at its default cost. */
const SERVER_ARGON2ID = /^\$argon2id\$v=19\$m=65536,t=3,p=4\$/;

const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const LINK = stepUrn('upstream_link');

/** The provider as an admin sets it up by hand, until the file holds it (#1339). */
const PROVIDER = 'oidc_corp';
const PROVIDER_CLIENT = 'acme-qauth';
const PROVIDER_SECRET = 'an-upstream-client-secret-of-some-length-1344';

const passwordOf = (name: string) => `fixture-only-password-${name}`;
const addressOf = (name: string) => `${name}@acme.example`;

/** A provider of the test on the HTTPS fixture. */
async function servedProvider(fixture: LocalHttpsFixture): Promise<FakeProvider> {
  const provider = await createFakeProvider({ issuer: fixture.origin });
  provider.register({
    clientId: PROVIDER_CLIENT,
    method: 'client_secret_basic',
    clientSecret: PROVIDER_SECRET,
    redirectUris: [`${ISSUER}/upstream/${PROVIDER}/callback`],
  });
  fixture.handler = (req, body, res) => {
    const headers = Object.fromEntries(
      Object.entries(req.headers).flatMap(([name, value]) =>
        typeof value === 'string' ? [[name, value]] : []
      )
    );
    provider
      .answer({
        method: req.method ?? 'GET',
        url: `${fixture.origin}${req.url ?? '/'}`,
        headers,
        body: body.toString('utf8'),
      })
      .then(
        (answer) => {
          res.writeHead(answer.status, answer.headers);
          res.end(Buffer.from(answer.body));
        },
        () => {
          res.writeHead(500);
          res.end();
        }
      );
  };
  return provider;
}

describe('a Keycloak realm, migrated end to end (#1344, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let server: ServerWithCli | undefined;
  let fixture: LocalHttpsFixture | undefined;
  let provider: FakeProvider;
  let dockerUp = false;
  let realmId = '';
  /** What `qauth migrate keycloak` wrote. */
  let converted = '';
  /** The report of `db:import-users`, one entry per record. */
  let imported: Record<string, unknown>[] = [];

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
    fixture = await startLocalHttpsFixture();
    provider = await servedProvider(fixture);
    server = await bootServerWithCli(infra, await generateJwtPem(), {
      // Every sign-in of the suite comes from one address.
      AUTHORIZE_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
      TOKEN_RATE_LIMIT: '10000',
      TOKEN_RATE_LIMIT_LENIENT: '10000',
    });
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name: 'acme', issuer: ISSUER, enabled: true },
      HOST
    );
    realmId = realm.id;
    await provisionRealmKeys(app(), 'acme');
    converted = await convert(server);
    await importRealm(server);
    imported = await importPeople(infra.postgres.connectionString);
  }, 300_000);

  afterAll(async () => {
    await server?.booted.close();
    await fixture?.close();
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
    const run = await cli.run(['migrate', 'keycloak', source, '--realm', 'acme', '--out', out], {});
    expect(run.code, run.stderr).toBe(0);
    return out;
  }

  /** Plan the whole file, then import it part by part, until the plan is empty. */
  async function importRealm(cli: ServerWithCli): Promise<void> {
    const operator = await operatorServiceAccount(app(), realmId, 'security-admin');
    const approver = await humanApprover(app(), realmId);
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } = await import('../testing/approval-factor');
    const factor = createTestApprovalFactor();
    const path = join(converted, 'realm.json');
    const file = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
    const diff = ['realm', 'diff', '--realm', realmId, '--file', path, '--exit-code'];

    const planned = await cli.run(diff, operator.env);
    // 4: the realm is not what the file says, yet.
    expect(planned.code, planned.stderr).toBe(4);
    expect(planned.stdout).toContain(`Import plan for realm ${realmId}`);

    for (const part of PARTS) {
      const partPath = join(converted, `${part}.json`);
      writeFileSync(partPath, JSON.stringify({ realm: file['realm'], [part]: file[part] }));
      const importing = cli.start(
        ['realm', 'import', '--realm', realmId, '--file', partPath, '--wait', '--print-secrets'],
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
        const approval = await approveRequest(app(), factor, realmId, approvalId, approver);
        expect(approval.status).toBe('approved');
      }
      expect(await done, `${part}: ${importing.stderr()}`).toBe(0);
      expect(importing.stdout()).toContain('Applied plan ');
    }

    const after = await cli.run(diff, operator.env);
    expect(after.code, `${after.stdout}${after.stderr}`).toBe(0);
    expect(after.stdout).toContain('No change: the file matches the realm.');
  }

  /** `db:import-users` as its process runs it, on the file of people. */
  async function importPeople(databaseUrl: string): Promise<Record<string, unknown>[]> {
    const { runImportProcess } = await import('./helpers/import-users-command');
    const report = join(converted, 'users-report.jsonl');
    const printed: string[] = [];
    const print = (line: string) => printed.push(line);
    const code = await runImportProcess(
      ['--realm=acme', `--file=${join(converted, 'users.jsonl')}`, `--report=${report}`],
      { DATABASE_URL: databaseUrl },
      { out: print, err: print },
      {
        operator: () => ({
          name: 'migration-operator',
          uid: 4343,
          loginUid: 1000,
          sudoUser: null,
          host: 'db-host-1',
        }),
      }
    );
    expect(code, printed.join('\n')).toBe(0);
    return readFileSync(report, 'utf8')
      .trimEnd()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, unknown>);
  }

  // ── A person in a browser, on the realm's own host ───────────────────────

  /** Send as the browser holding `jar` does, on the pages of the realm. */
  const browse: NonNullable<Parameters<typeof answerInteractionStep>[3]> = async (jar, options) => {
    const cookie = jar.header();
    const response = await app().inject({
      ...options,
      headers: {
        ...options.headers,
        ...(cookie === undefined ? {} : { cookie }),
        // The harness writes the default realm's origin.
        ...(options.headers?.['origin'] === undefined ? {} : { origin: ISSUER }),
        host: HOST,
      },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  };

  type Answer = Readonly<Record<string, string | boolean>>;
  /** What a person says at the steps after they have proved who they are. */
  const AFTERWARDS: Readonly<Record<string, Answer>> = {
    // An answer without a passkey declines the offer to add one.
    [stepUrn('webauthn_create')]: {},
    [stepUrn('consent')]: { decision: 'allow', remember: true },
  };
  /** What `name` says at the steps that ask for their Keycloak password. */
  const signInAs = (name: string, password = passwordOf(name)): Record<string, Answer> => ({
    [IDENTIFIER]: { login_hint: addressOf(name) },
    [PASSWORD]: { password },
  });

  /**
   * Answer each step of the hosted pages from the page `location`, until the
   * browser is sent to the app: answers the URL it is sent to, and the steps.
   *
   * @throws Error at a step `answers` does not name, and at a refused answer
   */
  async function toApp(
    jar: CookieJar,
    location: unknown,
    answers: Readonly<Record<string, Answer>>
  ): Promise<{ readonly callback: URL; readonly steps: readonly string[] }> {
    const steps: string[] = [];
    const known = { ...AFTERWARDS, ...answers };
    let at = new URL(String(location), ISSUER);
    while (at.origin === ISSUER) {
      expect(at.pathname.startsWith(CEREMONY_PAGE_PREFIX), at.href).toBe(true);
      const browser = { jar, interactionId: at.pathname.slice(CEREMONY_PAGE_PREFIX.length) };
      const { step } = await readInteractionStep(app(), browser.interactionId, browse);
      const answer = known[step];
      if (answer === undefined) throw new Error(`the sign-in goes on at ${step}`);
      steps.push(step);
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
    return { callback: at, steps };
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
  async function redeem(callback: URL, verifier: string): Promise<Record<string, unknown>> {
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
    expect(callback.searchParams.get('state')).toBe('migration-state');
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { host: HOST, 'content-type': 'application/x-www-form-urlencoded' },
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
  async function signIn(
    answers: Readonly<Record<string, Answer>>
  ): Promise<Record<string, unknown>> {
    const jar = new CookieJar();
    const { url, verifier } = authorizationRequest();
    const asked = await browse(jar, { method: 'GET', url });
    expect(asked.statusCode, asked.body).toBe(302);
    const { callback } = await toApp(jar, asked.headers['location'], answers);
    return redeem(callback, verifier);
  }

  /**
   * Sign in to the app through the identity provider, as the person `sub` is
   * there, and answer what QAuth still asks with `answers`: the claims of the
   * ID token, and the steps that were asked.
   */
  async function signInThroughProvider(
    sub: string,
    answers: Readonly<Record<string, Answer>> = {}
  ): Promise<{ claims: Record<string, unknown>; steps: readonly string[] }> {
    const jar = new CookieJar();
    const { url, verifier } = authorizationRequest({ qauth_upstream: PROVIDER });
    const asked = await browse(jar, { method: 'GET', url });
    expect(asked.statusCode, asked.body).toBe(302);
    const start = new URL(String(asked.headers['location']), ISSUER);
    const waiting = await browse(jar, { method: 'GET', url: `${start.pathname}${start.search}` });
    const link = /<a class="alt-action" href="([^"]+)"/.exec(waiting.body)?.[1];
    if (link === undefined) throw new Error(`no link to the provider: ${waiting.body}`);

    // The provider names farid's own address, which alone links nothing: the
    // test looks at the steps for that.
    const answered = provider.authorize(new URL(decodeHtmlEntities(link)), {
      sub,
      claims: { email: addressOf('farid'), email_verified: true },
    });
    expect(answered['error']).toBeUndefined();
    const back = await browse(jar, {
      method: 'GET',
      url: `/upstream/${PROVIDER}/callback?${new URLSearchParams(answered).toString()}`,
    });
    expect(back.statusCode, back.body).toBe(303);
    const { callback, steps } = await toApp(jar, back.headers['location'], answers);
    return { claims: await redeem(callback, verifier), steps };
  }

  /** The password hash the realm holds for `name`, and whose it is. */
  async function passwordRowOf(
    name: string
  ): Promise<{ user_id: string; hash: string } | undefined> {
    const { rows } = await app().dbPool.query<{ user_id: string; hash: string }>(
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

  it('imports everybody with a password under their Keycloak id, and nobody the report left out', async () => {
    const names = [...HASHED.map(([name]) => name), DISABLED].sort();
    expect(imported).toEqual(
      names.map((name, index) => ({
        line: index + 1,
        status: 'imported',
        source_subject: idOf[name],
        sub: idOf[name],
      }))
    );
    const { rows } = await app().dbPool.query<{ id: string }>(
      'SELECT id FROM users WHERE realm_id = $1',
      [realmId]
    );
    const accounts = rows.map(({ id }) => id);
    expect(accounts.sort()).toEqual(names.map((name) => idOf[name]).sort());
    for (const name of LEFT_OUT) {
      expect(idOf[name]).toBeDefined();
      expect(accounts).not.toContain(idOf[name]);
    }
  });

  it.each(HASHED)(
    'signs %s in with the password they had, and hashes it anew from %s',
    async (name, hashed) => {
      const before = await passwordRowOf(name);
      expect(before?.user_id).toBe(idOf[name]);
      expect(before?.hash.slice(0, hashed.length)).toBe(hashed);
      expect(before?.hash).not.toMatch(SERVER_ARGON2ID);

      await expect(signIn(signInAs(name, 'fixture-only-password'))).rejects.toThrow(
        `refused at ${PASSWORD}: invalid_credentials`
      );
      expect((await passwordRowOf(name))?.hash).toBe(before?.hash);

      const claims = await signIn(signInAs(name));
      // The mappers of the app came along. The roles and groups are the default
      // ones alone: a person's own are not carried over yet (#1343).
      expect(claims).toMatchObject({
        iss: ISSUER,
        sub: idOf[name],
        tenant: 'acme',
        roles: ['customer'],
        groups: ['default-roles'],
      });
      const after = await passwordRowOf(name);
      expect(after?.hash).toMatch(SERVER_ARGON2ID);

      // The new hash is of the same password.
      expect((await signIn(signInAs(name)))['sub']).toBe(idOf[name]);
      expect((await passwordRowOf(name))?.hash).toBe(after?.hash);
    }
  );

  it('keeps a person out who is disabled in Keycloak', async () => {
    expect((await passwordRowOf(DISABLED))?.user_id).toBe(idOf[DISABLED]);
    await expect(signIn(signInAs(DISABLED))).rejects.toThrow(
      `refused at ${PASSWORD}: invalid_credentials`
    );
  });

  it('signs the federated person in through the identity provider', async () => {
    // The file has neither the provider (#1339) nor the link (#1343) yet. So an
    // admin sets the provider up, and the person links it once, with the
    // password they had.
    await app().repositories.realmUpstreamProviders.create({
      realmId,
      type: PROVIDER,
      displayName: 'Acme Corp',
      displayOrder: 0,
      hidden: false,
      enabled: true,
      marksVerified: true,
      config: await sealUpstreamOidcConfig(
        app().signer,
        { realmId, providerId: PROVIDER, caller: 'api' },
        {
          issuer: provider.issuer,
          clientId: PROVIDER_CLIENT,
          clientAuthentication: { method: 'client_secret_basic', clientSecret: PROVIDER_SECRET },
        }
      ),
    });
    const person = peopleOf(SAMPLE).find(([name]) => name === 'farid')?.[1] as {
      readonly federatedIdentities?: readonly { readonly userId: string }[];
    };
    const sub = person.federatedIdentities?.[0]?.userId ?? '';
    expect(sub).not.toBe('');

    const linking = await signInThroughProvider(sub, {
      [LINK]: { decision: 'link' },
      ...signInAs('farid'),
    });
    expect(linking.steps.slice(0, 3)).toEqual([LINK, IDENTIFIER, PASSWORD]);
    expect(linking.claims['sub']).toBe(idOf['farid']);

    // From then on the provider alone signs them in: a step that asks who they
    // are would have no answer here.
    expect((await signInThroughProvider(sub)).claims['sub']).toBe(idOf['farid']);
  });
});

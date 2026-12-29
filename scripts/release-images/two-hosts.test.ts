/**
 * The two-host check's reading of the answers (#1513). `two-hosts.mjs` runs
 * against the real images in CI's smoke jobs and in release-images.yml; what
 * is held here is that it refuses the answers a build with a baked-in host
 * would give, and that it names each app's own settings.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { APPS, ceremonyProblems, signInProblems } from './two-hosts-lib.mjs';

const ROOT = join(import.meta.dirname, '../..');

const CLIENTS = [
  { issuer: 'http://localhost:1', clientId: 'one', url: 'http://localhost:2' },
  { issuer: 'http://127.0.0.1:3', clientId: 'two', url: 'http://127.0.0.1:4' },
] as const;

/** The answer to `/auth/login` of an app configured as `client`. */
function login(client: { issuer: string; clientId: string; url: string }) {
  const target = new URL(`${client.issuer}/oauth/authorize`);
  target.searchParams.set('client_id', client.clientId);
  target.searchParams.set('redirect_uri', `${client.url}/auth/callback`);
  return { status: 303, location: target.href, body: '' };
}

describe('the sign-in of two copies of one build', () => {
  it('passes when each goes to its own realm', () => {
    expect(signInProblems(CLIENTS, CLIENTS.map(login))).toEqual([]);
  });

  it('fails the copy that goes to the other’s realm, as a baked-in issuer would send it', () => {
    const [one, two] = CLIENTS;
    const baked = login({ ...two, issuer: one.issuer });
    expect(signInProblems(CLIENTS, [login(one), baked])).toEqual([
      'http://127.0.0.1:4: the authorization endpoint is http://localhost:1/oauth/authorize, not http://127.0.0.1:3/oauth/authorize',
    ]);
  });

  it('fails a client or a callback that is not the copy’s own', () => {
    const [one, two] = CLIENTS;
    const baked = login({ ...one, issuer: two.issuer });
    expect(signInProblems(CLIENTS, [login(one), baked])).toEqual([
      'http://127.0.0.1:4: client_id is one, not two',
      'http://127.0.0.1:4: redirect_uri is http://localhost:2/auth/callback, not http://127.0.0.1:4/auth/callback',
    ]);
  });

  it.each([
    ['a page', { status: 200, location: null, body: '' }],
    ['a failure', { status: 503, location: null, body: '' }],
    [
      'a redirect to a path of its own',
      { status: 303, location: '/signed-out', body: '' },
    ],
  ])('fails %s in place of the redirect', (_, answer) => {
    expect(signInProblems(CLIENTS, [login(CLIENTS[0]), answer])).toHaveLength(
      1
    );
  });
});

describe('the sign-in page of two copies of one build', () => {
  const COPIES = [
    {
      origin: 'http://localhost:1',
      name: 'Realm one',
      url: 'http://localhost:2',
    },
    {
      origin: 'http://127.0.0.1:3',
      name: 'Realm two',
      url: 'http://127.0.0.1:4',
    },
  ] as const;
  const page = (body: string, status = 200) => ({
    status,
    location: null,
    body,
  });

  it('passes when each shows its own realm', () => {
    expect(
      ceremonyProblems(COPIES, [
        page('<h1>Realm one</h1>'),
        page('<h1>Realm two</h1>'),
      ])
    ).toEqual([]);
  });

  it('fails the copy that shows the other’s realm', () => {
    expect(
      ceremonyProblems(COPIES, [
        page('<h1>Realm one</h1>'),
        page('<h1>Realm one</h1>'),
      ])
    ).toEqual([
      'http://127.0.0.1:4: the sign-in page does not show its realm, Realm two',
      'http://127.0.0.1:4: the sign-in page names the other realm (Realm one)',
    ]);
  });

  it('fails a page that names the other’s origin beside its own realm', () => {
    expect(
      ceremonyProblems(COPIES, [
        page('Realm one <link href="http://127.0.0.1:3/a.css">'),
        page('Realm two'),
      ])
    ).toEqual([
      'http://localhost:2: the sign-in page names the other realm (http://127.0.0.1:3)',
    ]);
  });

  it('fails an answer that is not the page', () => {
    expect(
      ceremonyProblems(COPIES, [page('Realm one'), page('', 503)])
    ).toEqual(['http://127.0.0.1:4: the sign-in page answered 503']);
  });
});

describe('the settings each app is started with', () => {
  /** Where each app's own code names the variables it reads. */
  const SETTINGS: Record<string, readonly string[]> = {
    'ceremony-app': ['apps/ceremony-app/src/server/config.ts'],
    'account-console': ['apps/account-console/src/server/settings.ts'],
    'admin-console': ['apps/admin-console/src/server/settings.ts'],
    'developer-portal': [
      'apps/developer-portal/src/server/config.ts',
      'apps/developer-portal/src/server/settings.ts',
    ],
  };

  it('covers each app once', () => {
    expect(Object.keys(APPS).sort()).toEqual(Object.keys(SETTINGS).sort());
  });

  it.each(Object.keys(APPS))('are variables %s reads', (app) => {
    const source = (SETTINGS[app] ?? [])
      .map((file) => readFileSync(join(ROOT, file), 'utf8'))
      .join('\n');
    const environment = APPS[app]?.environment({
      issuer: 'i',
      clientId: 'c',
      keyFile: 'k',
      url: 'u',
      secret: 's',
      realmId: 'r',
      interactionApi: 'a',
    });
    for (const name of Object.keys(environment ?? {}))
      expect(source).toContain(`'${name}'`);
  });
});

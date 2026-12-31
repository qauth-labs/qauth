import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  AUTH_SERVER_KEYS,
  DEVELOPER_PORTAL_KEYS,
  HSTS_KEYS,
  SERVER_CONFIG_KEYS,
} from './keys';
import { type ConfigKey, defineKeys } from './types';

/**
 * `docker-compose.yml` hands a container the variables its `environment:` map
 * names and no others, so a key that is missing there is dropped without a
 * word, whatever `.env` says (#1601). Every registry key is on the map of the
 * service that reads it, or on {@link NOT_FORWARDED} with the reason.
 */

const COMPOSE_FILE = readFileSync(
  join(resolve(__dirname, '../../../../../..'), 'docker-compose.yml'),
  'utf8'
);

/** The keys `docker-compose.yml` does not take from `.env`, each with the reason. */
const NOT_FORWARDED: Readonly<Record<string, string>> = {
  // The auth server's.
  DATABASE_URL:
    "the file writes it: its own postgres service, with DB_PASSWORD from '.env'",
  REDIS_URL:
    'left out: the file gives the host, the port and the password of its own redis service',
  REDIS_HOST: 'the file writes it: its own redis service',
  REDIS_PORT: 'the file writes it: its own redis service',
  HOST: 'the file writes it: the other containers must reach the process',
  PORT: 'the file writes it: the healthcheck and the realm origin name the port',
  VITEST: 'the test runner sets it, never a deployment',
  KEY_ROTATION_TEST_DAY_SECONDS:
    'test support, refused unless NODE_ENV is test',
  // The developer portal's.
  AUTH_SERVER_URL: "the file writes it, from PORTAL_AUTH_SERVER_URL in '.env'",
  PORTAL_CLIENT_ID:
    "the file writes it, from SYSTEM_CLIENT_ID in '.env', the auth server's name",
};

/** The variables of one service's `environment:` map, each with its value as written. */
function environmentOf(
  service: string,
  compose: string
): ReadonlyMap<string, string> {
  const variables = new Map<string, string>();
  let inService = false;
  let inEnvironment = false;
  for (const line of compose.split(/\r?\n/)) {
    if (/^\s*(#|$)/.test(line)) continue;
    // A service is a key at two spaces, its own keys stand at four, and the
    // variables of its map at six.
    if (/^ {0,2}\S/.test(line)) inService = line === `  ${service}:`;
    if (/^ {0,4}\S/.test(line)) {
      inEnvironment = inService && line === '    environment:';
      continue;
    }
    if (!inEnvironment) continue;
    const variable = /^ {6}([A-Z][A-Z0-9_]*):(?: (.*))?$/.exec(line);
    if (variable === null)
      throw new Error(`${service}: cannot read the variable in "${line}"`);
    const [, name = '', value = ''] = variable;
    if (variables.has(name))
      throw new Error(`${service}: ${name} is on the map twice`);
    variables.set(name, value.replace(/(^|\s)#.*$/, '').trim());
  }
  if (variables.size === 0)
    throw new Error(`${service} has no environment map`);
  return variables;
}

/**
 * Whether the map takes `name` from `.env`: the bare `NAME:`, which Compose
 * resolves itself, or a value that reads `${NAME}`, with a default or without.
 */
function isForwarded(
  name: string,
  environment: ReadonlyMap<string, string>
): boolean {
  const value = environment.get(name);
  return (
    value !== undefined &&
    (value === '' || new RegExp(`\\$\\{${name}[:}?+-]`).test(value))
  );
}

/** What is wrong with the forwarding of `keys` by one service, a line per key. */
function forwardingProblems(
  keys: readonly ConfigKey[],
  service: string,
  compose: string = COMPOSE_FILE,
  notForwarded: Readonly<Record<string, string>> = NOT_FORWARDED
): string[] {
  const environment = environmentOf(service, compose);
  return keys
    .flatMap((key) => [key.name, ...key.aliases.map((alias) => alias.name)])
    .flatMap((name) => {
      const listed = Object.hasOwn(notForwarded, name);
      if (isForwarded(name, environment)) {
        return listed
          ? [
              `${name}: docker-compose.yml forwards it; take it off the NOT_FORWARDED list`,
            ]
          : [];
      }
      return listed
        ? []
        : [
            `${name}: docker-compose.yml drops it; add a bare "${name}:" to the ${service} service's environment, or add it to the NOT_FORWARDED list with the reason`,
          ];
    });
}

const AUTH_SERVER_PROCESS_KEYS = [...SERVER_CONFIG_KEYS, ...AUTH_SERVER_KEYS];

describe('the environment docker-compose.yml forwards', () => {
  it('takes every key of the auth server from .env, or says why not', () => {
    expect(forwardingProblems(AUTH_SERVER_PROCESS_KEYS, 'auth-server')).toEqual(
      []
    );
  });

  it('takes every key of the developer portal from .env, or says why not', () => {
    expect(
      forwardingProblems(DEVELOPER_PORTAL_KEYS, 'developer-portal')
    ).toEqual([]);
  });

  it.each(['account-console', 'admin-console', 'developer-portal'])(
    'takes the HSTS keys of the %s from .env (#1855)',
    (service) => {
      expect(HSTS_KEYS).toHaveLength(2);
      expect(forwardingProblems(HSTS_KEYS, service)).toEqual([]);
    }
  );

  it('lists only keys of the registry as not forwarded', () => {
    const names = new Set(
      [...AUTH_SERVER_PROCESS_KEYS, ...DEVELOPER_PORTAL_KEYS].map(
        (key) => key.name
      )
    );
    expect(
      Object.keys(NOT_FORWARDED).filter((name) => !names.has(name))
    ).toEqual([]);
  });
});

describe('the check of the forwarded environment', () => {
  const key = (name: string, aliases: ConfigKey['aliases'] = []) =>
    defineKeys([
      {
        name,
        tier: 'advanced',
        role: 'deployment',
        owner: 'server',
        digest: 'node',
        default: null,
        since: '0.4.0',
        docs: 'A key of the test.',
        aliases,
      },
    ]);
  const compose = [
    'services:',
    '  auth-server:',
    '    image: qauth',
    '    environment:',
    '      # COMMENTED_OUT: ${COMMENTED_OUT}',
    '      BARE:',
    '      WITH_DEFAULT: ${WITH_DEFAULT:-1}',
    '      FIXED: 3000 # NOT_THIS',
    '      FROM_ANOTHER: ${ANOTHER:-x}',
    '    ports:',
    "      - '3000:3000'",
    '  other:',
    '    environment:',
    '      ELSEWHERE:',
  ].join('\n');
  const problems = (name: string, notForwarded = {}) =>
    forwardingProblems(key(name), 'auth-server', compose, notForwarded);

  it.each(['BARE', 'WITH_DEFAULT'])('accepts the forwarded key %s', (name) => {
    expect(problems(name)).toEqual([]);
  });

  it.each([
    'BRAND_NEW_KEY',
    'COMMENTED_OUT',
    'FIXED',
    'FROM_ANOTHER',
    'ELSEWHERE',
  ])('names the key %s, which the service does not get from .env', (name) => {
    expect(problems(name)).toEqual([
      expect.stringContaining(`${name}: docker-compose.yml drops`),
    ]);
  });

  it('accepts a key the list gives a reason for', () => {
    expect(problems('FIXED', { FIXED: 'the file writes it' })).toEqual([]);
  });

  it('names a listed key that the file forwards after all', () => {
    expect(problems('BARE', { BARE: 'stale' })).toEqual([
      expect.stringContaining('BARE: '),
    ]);
  });

  it('names a deprecated name the file drops', () => {
    const renamed = key('BARE', [
      { name: 'OLD_NAME', deprecatedSince: '0.4.0' },
    ]);
    expect(forwardingProblems(renamed, 'auth-server', compose, {})).toEqual([
      expect.stringContaining('OLD_NAME: '),
    ]);
  });

  it('refuses a file it cannot read', () => {
    expect(() => environmentOf('missing', compose)).toThrow(
      'missing has no environment map'
    );
    expect(() =>
      environmentOf('auth-server', `${compose}\n`.replace('BARE:', '- BARE'))
    ).toThrow('cannot read the variable');
  });

  it('takes INTERNAL_TLS_DENIED_CERTIFICATES from .env in the distributed deployment, for every process (#1859)', () => {
    const compose = readFileSync(
      join(
        resolve(__dirname, '../../../../../..'),
        'deploy/reference/distributed/docker-compose.yml'
      ),
      'utf8'
    );
    // The map every QAuth process merges, which the signer, web and api start with.
    const shared =
      /^x-qauth-shared-environment: &qauth-shared-environment\n((?: {2}.*\n)+)/m.exec(
        compose
      )?.[1] ?? '';
    expect(shared).toContain(
      '  INTERNAL_TLS_DENIED_CERTIFICATES: ${INTERNAL_TLS_DENIED_CERTIFICATES:-}\n'
    );
    for (const service of ['signer', 'web-1', 'api-1']) {
      expect(compose, service).toMatch(
        new RegExp(
          `^ {2}${service}:\\n(?: {4}.*\\n)*? {4}environment:.*\\n {6}<<: .*\\*qauth-shared-environment\\b`,
          'm'
        )
      );
    }
  });
});

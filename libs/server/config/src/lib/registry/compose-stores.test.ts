import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * How `docker-compose.yml` runs its two stores, Postgres and Redis: each
 * takes its password from `.env`, with no value of its own, and is published
 * on this machine's loopback address alone.
 */

const WORKSPACE_ROOT = resolve(__dirname, '../../../../../..');
const COMPOSE_FILE = readFileSync(
  join(WORKSPACE_ROOT, 'docker-compose.yml'),
  'utf8'
);
const ENV_EXAMPLE = readFileSync(
  join(WORKSPACE_ROOT, '.env.docker.example'),
  'utf8'
);

/** The lines of one service, comments and blank lines left out. */
function serviceLines(service: string): string[] {
  const lines = COMPOSE_FILE.split(/\r?\n/).filter(
    (line) => !/^\s*(#|$)/.test(line)
  );
  const start = lines.indexOf(`  ${service}:`);
  if (start === -1)
    throw new Error(`docker-compose.yml has no service ${service}`);
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((line) => /^ {0,2}\S/.test(line));
  return end === -1 ? rest : rest.slice(0, end);
}

/** The entries of a service's `ports:`. */
function portsOf(service: string): string[] {
  const lines = serviceLines(service);
  const start = lines.indexOf('    ports:');
  if (start === -1) return [];
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((line) => !/^ {6}- /.test(line));
  return (end === -1 ? rest : rest.slice(0, end)).map((line) =>
    line.replace(/^ {6}- /, '').replace(/^'(.*)'$/, '$1')
  );
}

describe('the stores of docker-compose.yml', () => {
  it.each([
    ['postgres', '127.0.0.1:5432:5432'],
    ['redis', '127.0.0.1:6379:6379'],
  ])('publishes %s on the loopback address alone', (service, port) => {
    expect(portsOf(service)).toEqual([port]);
  });

  it.each(['DB_PASSWORD', 'REDIS_PASSWORD'])(
    'has no value of its own for %s',
    (name) => {
      const uses =
        COMPOSE_FILE.match(new RegExp(`\\$\\{${name}[^}]*\\}`, 'g')) ?? [];
      expect(uses.length).toBeGreaterThan(1);
      // `:?` stops Compose when the variable is unset or empty.
      expect(uses.filter((use) => !use.startsWith(`\${${name}:?`))).toEqual([]);
      expect(ENV_EXAMPLE.match(new RegExp(`^${name}=.*$`, 'gm'))).toEqual([
        `${name}=`,
      ]);
    }
  );

  it('starts Redis with the password, and gives it to the auth server', () => {
    expect(serviceLines('redis').join('\n')).toMatch(
      /--requirepass[\s\S]*?\$\{REDIS_PASSWORD:\?/
    );
    const environment = serviceLines('auth-server').join('\n');
    expect(environment).toMatch(
      /^ {6}REDIS_PASSWORD: '?\$\{REDIS_PASSWORD:\?/m
    );
    // A URL would win over the password beside it.
    expect(environment).not.toMatch(/^ {6}REDIS_URL:/m);
  });
});

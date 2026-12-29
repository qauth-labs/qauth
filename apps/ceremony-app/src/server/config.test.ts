import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  CEREMONY_SETTINGS,
  readCeremonyConfig,
  SERVER_SETTINGS,
} from './config';

const APP_ROOT = join(import.meta.dirname, '../..');
const SOURCE_ROOT = join(APP_ROOT, 'src');

/** A name that reads as a secret, a key or a credential. */
const SECRET_NAME =
  /SECRET|KEY|TOKEN|PASSWORD|PASSPHRASE|PRIVATE|CREDENTIAL|SALT|PEPPER|CERT|PEM|JWK|SIGN|HMAC|COOKIE|SESSION|AUTH/i;

/** The app's own code, the code that ships: not its tests or test helpers. */
function shippedSources(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory())
      return entry.name === 'testing' ? [] : shippedSources(path);
    if (!/\.(?:ts|tsx|js|mjs)$/.test(entry.name)) return [];
    if (/\.test\.(?:ts|tsx)$/.test(entry.name)) return [];
    return [path];
  });
}

/**
 * The ceremony app holds no private key and no server secret (#618, ADR-019
 * Decision 5): its one required setting is where the auth server is.
 */
describe('the ceremony app’s configuration', () => {
  it('is the auth server’s address, how the app listens and where a hosted challenge runs, nothing else', () => {
    expect([...CEREMONY_SETTINGS]).toEqual([
      'INTERACTION_API_URL',
      'CEREMONY_TRUST_PROXY',
      'CEREMONY_PSEUDO_LOCALE',
      'CEREMONY_CHALLENGE_ORIGIN',
    ]);
    expect([...SERVER_SETTINGS]).toEqual(['PORT', 'HOST']);
  });

  it('names no secret, key or credential', () => {
    for (const name of [...CEREMONY_SETTINGS, ...SERVER_SETTINGS]) {
      expect(SECRET_NAME.test(name), name).toBe(false);
    }
  });

  it('is read in one place: no other code of the app reads the environment', () => {
    const readers = shippedSources(SOURCE_ROOT)
      .filter((path) =>
        /process\.env|import\.meta\.env|process\[/.test(
          readFileSync(path, 'utf8')
        )
      )
      .map((path) => relative(SOURCE_ROOT, path));
    expect(readers).toEqual(['server/config.ts']);
  });

  it('is what the image and the Compose services set, and what the README lists', () => {
    const dockerfile = readFileSync(join(APP_ROOT, 'Dockerfile'), 'utf8');
    const envInImage = [
      ...dockerfile.matchAll(/^\s*ENV\s+([A-Z_][A-Z0-9_]*)/gm),
    ].map(([, name]) => name);
    for (const name of envInImage) {
      expect(SECRET_NAME.test(name ?? ''), `Dockerfile ENV ${name}`).toBe(
        false
      );
    }
    const readme = readFileSync(join(APP_ROOT, 'README.md'), 'utf8');
    for (const name of [...CEREMONY_SETTINGS, ...SERVER_SETTINGS]) {
      expect(readme, name).toContain(`\`${name}\``);
    }
    expect(readme).not.toMatch(/\b[A-Z_]*SECRET[A-Z_]*\b/);
  });

  it('needs the Interaction API’s origin and nothing more', () => {
    expect(() => readCeremonyConfig({})).toThrow(/INTERACTION_API_URL/);
    expect(
      readCeremonyConfig({ INTERACTION_API_URL: 'http://auth-server:3000' })
    ).toEqual({
      interactionApiUrl: 'http://auth-server:3000',
      trustProxy: false,
      locales: ['en'],
    });
  });

  it('takes the challenge host’s origin, and none when it is blank (#1021)', () => {
    const base = { INTERACTION_API_URL: 'http://auth-server:3000' };
    expect(
      readCeremonyConfig({
        ...base,
        CEREMONY_CHALLENGE_ORIGIN: 'https://challenge.example.com',
      }).challengeOrigin
    ).toBe('https://challenge.example.com');
    expect(
      readCeremonyConfig({
        ...base,
        CEREMONY_CHALLENGE_ORIGIN: 'https://challenge.example.com/',
      }).challengeOrigin
    ).toBe('https://challenge.example.com');
    expect(
      readCeremonyConfig({ ...base, CEREMONY_CHALLENGE_ORIGIN: '  ' })
    ).not.toHaveProperty('challengeOrigin');
    for (const refused of [
      'challenge.example.com',
      'ftp://challenge.example.com',
      'https://user:pass@challenge.example.com',
      'https://challenge.example.com/ui/challenge/',
      'https://challenge.example.com?x=1',
      'https://challenge.example.com#x',
    ]) {
      expect(
        () =>
          readCeremonyConfig({ ...base, CEREMONY_CHALLENGE_ORIGIN: refused }),
        refused
      ).toThrow(/CEREMONY_CHALLENGE_ORIGIN/);
    }
  });

  it('refuses an Interaction API URL that carries a credential', () => {
    expect(() =>
      readCeremonyConfig({
        INTERACTION_API_URL: 'https://user:secret@auth.example',
      })
    ).toThrow();
  });
});

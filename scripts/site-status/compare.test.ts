/**
 * What changed for the site between two status feeds (`compare.mts`), and the
 * CLI as RELEASING.md and `release-npm.yml` run it.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { compareFeeds, NOTHING_CHANGED, parseFeed } from './compare.mts';
import type { SiteStatus, SiteStatusFeature } from './export.mts';
import { SITE_STATUS_FORMAT } from './export.mts';

const passkeys: SiteStatusFeature = {
  id: 'passkey-sign-in',
  name: 'Passkey sign-in',
  state: 'partial',
};
const wallet: SiteStatusFeature = {
  id: 'wallet-federation',
  name: 'Wallet federation',
  state: 'shipped',
  flag: { name: 'WALLET_FEDERATION_ENABLED', default: 'off' },
};
const apiKeys: SiteStatusFeature = {
  id: 'api-keys',
  name: 'API keys',
  state: 'shipped',
};

const feed = (
  version: string,
  ...features: SiteStatusFeature[]
): SiteStatus => ({ format: SITE_STATUS_FORMAT, version, features });

describe('compareFeeds', () => {
  it('gives one line for each new feature, changed state and changed flag', () => {
    expect(
      compareFeeds(
        feed('0.4.0', passkeys, wallet),
        feed(
          '0.4.1',
          { ...passkeys, state: 'shipped' },
          {
            ...wallet,
            flag: { name: 'WALLET_FEDERATION_ENABLED', default: 'on' },
          },
          apiKeys
        )
      )
    ).toEqual([
      '- New: API keys (`api-keys`), shipped',
      '- Changed: Passkey sign-in (`passkey-sign-in`): state partial → shipped',
      '- Changed: Wallet federation (`wallet-federation`): flag `WALLET_FEDERATION_ENABLED`, off by default → `WALLET_FEDERATION_ENABLED`, on by default',
    ]);
  });

  it('says that nothing changed for two equal feeds, whatever their versions and order', () => {
    expect(
      compareFeeds(
        feed('0.4.0', passkeys, wallet),
        feed('0.4.1', wallet, passkeys)
      )
    ).toEqual([NOTHING_CHANGED]);
  });

  it('lists a feature that is gone, and the flag of a new one', () => {
    expect(
      compareFeeds(feed('0.4.0', passkeys), feed('0.4.1', wallet))
    ).toEqual([
      '- New: Wallet federation (`wallet-federation`), shipped, flag `WALLET_FEDERATION_ENABLED`, off by default',
      '- Gone: Passkey sign-in (`passkey-sign-in`)',
    ]);
  });

  it('puts every change of one feature on its one line', () => {
    expect(
      compareFeeds(
        feed('0.4.0', passkeys),
        feed('0.4.1', {
          ...passkeys,
          name: 'Passkeys',
          state: 'shipped',
          flag: { name: 'WEBAUTHN_ENABLED', default: 'on' },
        })
      )
    ).toEqual([
      '- Changed: Passkeys (`passkey-sign-in`): it was named "Passkey sign-in"; state partial → shipped; flag none → `WEBAUTHN_ENABLED`, on by default',
    ]);
  });
});

describe('parseFeed', () => {
  it('reads a feed', () => {
    const wanted = feed('0.4.0', passkeys, wallet);
    expect(parseFeed(JSON.stringify(wanted))).toEqual(wanted);
  });

  it('refuses an unknown format and names it', () => {
    expect(() =>
      parseFeed(
        JSON.stringify({ ...feed('0.4.0'), format: 'qauth-status/2-rc.0' })
      )
    ).toThrow(/format is "qauth-status\/2-rc\.0"/);
  });

  it.each([
    ['<!doctype html>', /not JSON/],
    ['null', /not a status feed/],
    ['{}', /format is undefined/],
    [
      JSON.stringify({ format: SITE_STATUS_FORMAT, version: '0.4.0' }),
      /no sound/,
    ],
    [
      JSON.stringify({ ...feed('0.4.0'), version: '`0.4.0`\n# Heading' }),
      /no sound/,
    ],
  ])('refuses %s', (text, problem) => {
    expect(() => parseFeed(text)).toThrow(problem);
  });
});

describe('compare.mts', () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'site-status-'));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const file = (name: string, content: unknown): string => {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(content));
    return path;
  };
  const compare = (...args: string[]) => {
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [join(import.meta.dirname, 'compare.mts'), ...args],
      { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } }
    );
    return { status, stdout, stderr };
  };

  it('prints the list', () => {
    expect(
      compare(
        file('before.json', feed('0.4.0', passkeys)),
        file('after.json', feed('0.4.1', passkeys, apiKeys))
      )
    ).toEqual({
      status: 0,
      stdout: '- New: API keys (`api-keys`), shipped\n',
      stderr: '',
    });
  });

  it('refuses a feed of an unknown format, and names the format', () => {
    const refused = compare(
      file('unknown.json', {
        ...feed('0.4.0'),
        format: 'qauth-status/2-rc.0',
      }),
      file('known.json', feed('0.4.0', passkeys))
    );
    expect(refused).toMatchObject({ status: 2, stdout: '' });
    expect(refused.stderr).toContain('"qauth-status/2-rc.0"');
  });

  it('refuses a file that is not there', () => {
    const missing = join(dir, 'missing.json');
    const refused = compare(missing, missing);
    expect(refused).toMatchObject({ status: 2, stdout: '' });
    expect(refused.stderr).toContain(missing);
  });

  it('refuses wrong arguments', () => {
    expect(compare('only-one.json')).toMatchObject({ status: 2, stdout: '' });
  });
});

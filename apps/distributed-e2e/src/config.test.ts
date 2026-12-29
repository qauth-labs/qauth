import { describe, expect, it } from 'vitest';

import {
  imagesFromEnv,
  LOCAL_IMAGES,
  onCi,
  suiteFile,
  SUITES,
  suitesOfShard,
} from './config';

describe('suitesOfShard', () => {
  it('takes every suite without a shard', () => {
    expect(suitesOfShard(undefined)).toEqual([...SUITES]);
    expect(suitesOfShard('')).toEqual([...SUITES]);
  });

  it('gives each suite exactly one shard, whatever the count', () => {
    for (const count of [1, 2, 3, 5]) {
      const taken = Array.from({ length: count }, (_, index) =>
        suitesOfShard(`${index + 1}/${count}`)
      ).flat();
      expect([...taken].sort(), `${count} shard(s)`).toEqual(
        [...SUITES].sort()
      );
    }
  });

  it('puts the suites on separate runners when there are enough of them', () => {
    expect(suitesOfShard('1/3')).toEqual(['deployment']);
    expect(suitesOfShard('2/3')).toEqual(['rotation']);
    expect(suitesOfShard('3/3')).toEqual(['sign-in']);
    expect(suitesOfShard('4/4')).toEqual([]);
  });

  it.each(['0/3', '4/3', '1', '1/0', 'a/b', '1/3 '])(
    'refuses %j as the integration config does',
    (shard) => {
      expect(() => suitesOfShard(shard)).toThrow(
        /QAUTH_INTEGRATION_SHARD must read/
      );
    }
  );

  it('names each suite file by the suffix the root config excludes', () => {
    for (const suite of SUITES)
      expect(suiteFile(suite)).toMatch(/\.distributed\.test\.ts$/);
  });
});

describe('imagesFromEnv', () => {
  it('builds the images when none is named', () => {
    expect(imagesFromEnv({})).toEqual({ ...LOCAL_IMAGES, build: true });
    expect(imagesFromEnv({ QAUTH_E2E_AUTH_SERVER_IMAGE: ' ' })).toEqual({
      ...LOCAL_IMAGES,
      build: true,
    });
  });

  it('runs the images named, building nothing', () => {
    expect(
      imagesFromEnv({
        QAUTH_E2E_AUTH_SERVER_IMAGE: 'registry.example/auth-server@sha256:1',
        QAUTH_E2E_CEREMONY_APP_IMAGE: 'registry.example/ceremony-app@sha256:3',
        QAUTH_E2E_MIGRATION_RUNNER_IMAGE:
          'registry.example/migration-runner@sha256:2',
      })
    ).toEqual({
      authServer: 'registry.example/auth-server@sha256:1',
      ceremonyApp: 'registry.example/ceremony-app@sha256:3',
      migrationRunner: 'registry.example/migration-runner@sha256:2',
      build: false,
    });
  });

  it('refuses some of the images without the others', () => {
    expect(() => imagesFromEnv({ QAUTH_E2E_AUTH_SERVER_IMAGE: 'a' })).toThrow(
      /together/
    );
    expect(() => imagesFromEnv({ QAUTH_E2E_CEREMONY_APP_IMAGE: 'c' })).toThrow(
      /together/
    );
    expect(() =>
      imagesFromEnv({
        QAUTH_E2E_AUTH_SERVER_IMAGE: 'a',
        QAUTH_E2E_MIGRATION_RUNNER_IMAGE: 'b',
      })
    ).toThrow(/together/);
  });
});

describe('onCi', () => {
  it.each([
    [undefined, false],
    ['', false],
    ['0', false],
    ['false', false],
    ['FALSE', false],
    ['true', true],
    ['1', true],
  ])('reads CI=%j as %j', (value, expected) => {
    expect(onCi({ CI: value })).toBe(expected);
  });
});

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * What the Compose files take away from QAuth's own containers (#1844, ADR-019
 * Decision 8): each has a read-only file system but for `/tmp`, no Linux
 * capability and no way to gain one. Which services are QAuth's is read from
 * the files, so a new one without the settings fails here. PostgreSQL, Redis
 * and nginx are not QAuth's images and keep their own.
 */

const WORKSPACE_ROOT = resolve(__dirname, '../../../../../..');
const read = (file: string) => readFileSync(join(WORKSPACE_ROOT, file), 'utf8');

const COMPOSE_FILE = read('docker-compose.yml');

/** The four settings, each with its value as the files write it. */
const SETTINGS: Readonly<Record<string, string>> = {
  read_only: 'true',
  tmpfs: '[/tmp]',
  cap_drop: '[ALL]',
  security_opt: "['no-new-privileges:true']",
};

/** The keys of one YAML mapping, each with its value or the lines under it. */
type Mapping = ReadonlyMap<string, string>;

/** The keys that stand at `indent` spaces in `text`, in order. */
function mappingAt(text: string, indent: number): Mapping {
  const key = new RegExp(`^ {${indent}}([\\w.<-]+):(?: (.*))?$`);
  const found = new Map<string, string>();
  let current: string | undefined;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*(#|$)/.test(line)) continue;
    const [, name, value = ''] = key.exec(line) ?? [];
    if (name !== undefined) {
      if (found.has(name)) throw new Error(`${name} is there twice`);
      found.set(name, value.replace(/(^|\s)#.*$/, '').trim());
      current = name;
    } else if (current !== undefined) {
      found.set(current, `${found.get(current)}\n${line}`);
    }
  }
  return found;
}

/** The services of a Compose file, each with what it takes over from an `x-` block (`<<: *name`). */
function servicesOf(compose: string): ReadonlyMap<string, Mapping> {
  const top = mappingAt(compose, 0);
  const anchors = new Map<string, Mapping>();
  for (const value of top.values()) {
    const anchor = /^&(\S+)\n/.exec(value)?.[1];
    if (anchor !== undefined) anchors.set(anchor, mappingAt(value, 2));
  }
  const merged = (mapping: Mapping): Mapping => {
    const names = mapping.get('<<')?.match(/(?<=\*)[\w-]+/g) ?? [];
    return new Map([
      ...names.flatMap((name) => {
        const block = anchors.get(name);
        if (block === undefined) throw new Error(`no block is named ${name}`);
        return [...merged(block)];
      }),
      ...mapping,
    ]);
  };
  return new Map(
    [...mappingAt(top.get('services') ?? '', 2)].map(([service, value]) => [
      service,
      merged(mappingAt(value, 4)),
    ])
  );
}

/** The services that run an image of this repository: built here, or named by the operator. */
function qauthServices(compose: string): [string, Mapping][] {
  return [...servicesOf(compose)].filter(
    ([, service]) =>
      service.has('build') ||
      /^(\$\{QAUTH_\w+_IMAGE\b|ghcr\.io\/qauth-labs\/)/.test(
        service.get('image') ?? ''
      )
  );
}

/** What the services of `compose` that run a QAuth image lack of the four settings. */
function lacking(compose: string): string[] {
  return qauthServices(compose).flatMap(([service, keys]) =>
    Object.entries(SETTINGS)
      .filter(([setting, value]) => keys.get(setting) !== value)
      .map(([setting]) => `${service} lacks ${setting}`)
  );
}

describe('the QAuth services of the Compose files', () => {
  it.each([
    [
      'docker-compose.yml',
      [
        'account-console',
        'admin-console',
        'auth-server',
        'ceremony-app',
        'developer-portal',
        'migration-runner',
      ],
    ],
    [
      'deploy/reference/distributed/docker-compose.yml',
      [
        'api-1',
        'api-2',
        'ceremony-app',
        'migration-runner',
        'signer',
        'web-1',
        'web-2',
      ],
    ],
  ])('have all four settings in %s', (file, services) => {
    const compose = read(file);
    expect(
      qauthServices(compose)
        .map(([service]) => service)
        .sort()
    ).toEqual(services);
    expect(lacking(compose)).toEqual([]);
  });

  it('fail the check when one of them lacks a setting', () => {
    const block = '    <<: *qauth-least-privilege\n';
    const all = Object.keys(SETTINGS);
    expect(lacking(COMPOSE_FILE.replace(block, ''))).toEqual(
      all.map((setting) => `migration-runner lacks ${setting}`)
    );
    for (const setting of all) {
      // Taken back by one service, and gone from the block they share.
      expect(
        lacking(
          COMPOSE_FILE.replace(block, `${block}    ${setting}: !reset null\n`)
        )
      ).toEqual([`migration-runner lacks ${setting}`]);
      expect(
        lacking(
          COMPOSE_FILE.replace(new RegExp(`^  ${setting}: .*\\n`, 'm'), '')
        )
      ).toHaveLength(6);
    }
    expect(
      lacking(
        COMPOSE_FILE.replace(
          'services:\n',
          'services:\n  another:\n    build:\n      context: .\n'
        )
      )
    ).toEqual(all.map((setting) => `another lacks ${setting}`));
  });
});

describe('the overlays of docker-compose.yml', () => {
  it('take all four settings back for the services Compose Watch writes into', () => {
    const watched = [...servicesOf(read('docker-compose.dev.yml'))].filter(
      ([, service]) => service.has('develop')
    );
    expect(watched.map(([service]) => service)).toEqual([
      'auth-server',
      'developer-portal',
      'ceremony-app',
    ]);
    for (const [service, keys] of watched) {
      for (const setting of Object.keys(SETTINGS)) {
        expect(keys.get(setting), `${service}: ${setting}`).toMatch(
          /^!reset (null|\[\])$/
        );
      }
    }
  });

  it('take back read_only alone for the consoles, whose keys come from variables', () => {
    const compose = read('docker-compose.consoles.yml');
    // Compose refuses such a secret in a read-only service.
    expect(mappingAt(compose, 0).get('secrets')).toMatch(/^ {4}environment: /m);
    for (const [service, keys] of servicesOf(compose)) {
      const own = Object.keys(SETTINGS)
        .filter((setting) => keys.has(setting))
        .map((setting) => `${setting}: ${keys.get(setting)}`);
      expect(own, service).toEqual(
        keys.has('secrets') ? ['read_only: !reset null'] : []
      );
    }
  });
});

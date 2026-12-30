/**
 * The parts CI splits a project's UI checks into: together they must run every suite, each test
 * once, or a split would drop a check unseen.
 */
import { describe, expect, it } from 'vitest';

import { PAGE_SUITES } from '../playwright.config.js';
import { ciParts, PARTS } from '../scripts/ci-parts.mts';
import { loadPages } from './registry.js';

describe('PARTS', () => {
  it('splits only projects that register pages', () => {
    const projects = loadPages().apps.map((app) => app.project);

    expect(projects).toEqual(expect.arrayContaining(Object.keys(PARTS)));
  });

  it.each(Object.entries(PARTS))('runs every suite of %s once', (_, parts) => {
    // The parts that share a list of suites are the shards of it: 1/n to n/n.
    const groups = new Map<string, (string | undefined)[]>();
    for (const { suites, shard } of parts) {
      const key = suites.join(' ');
      groups.set(key, [...(groups.get(key) ?? []), shard]);
    }

    expect([...groups.keys()].flatMap((key) => key.split(' ')).sort()).toEqual(
      [...PAGE_SUITES].sort()
    );
    for (const shards of groups.values()) {
      const whole =
        shards.length === 1
          ? [undefined]
          : shards.map((_, k) => `${k + 1}/${shards.length}`);
      expect(shards).toEqual(whole);
    }
  });
});

describe('ciParts', () => {
  it('gives a project with no parts one job, with no arguments', () => {
    expect(ciParts(['ui'])).toEqual([
      { id: 'ui', name: 'ui', project: 'ui', arguments: '' },
    ]);
  });

  it('gives a split project one job per part', () => {
    expect(ciParts(['admin-console']).slice(1)).toEqual([
      {
        id: 'admin-console-2',
        name: 'admin-console 2/3',
        project: 'admin-console',
        arguments:
          '--project=a11y --project=keyboard --project=mirror --shard=2/2',
      },
      {
        id: 'admin-console-3',
        name: 'admin-console 3/3',
        project: 'admin-console',
        arguments:
          '--project=phone --project=visual --project=links --project=no-js --project=size --project=csp',
      },
    ]);
  });

  it('gives no job when no project is affected', () => {
    expect(ciParts([])).toEqual([]);
  });
});

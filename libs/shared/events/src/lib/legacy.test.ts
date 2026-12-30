import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { LEGACY_EVENT_MAP } from './legacy';
import { getEventType } from './registry';

const REPO_ROOT = resolve(__dirname, '..', '..', '..', '..', '..');

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return entry.name.endsWith('.ts') && !/\.(test|spec)\.ts$/.test(entry.name)
      ? [path]
      : [];
  });
}

/** A dotted event name in single quotes: `'oauth.token.exchange.success'`. */
const QUOTED_NAME = /'([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+)'/g;

/**
 * The event names a source file writes, found the way the pull request of
 * #456 listed them: the value of each `event:` property (an audit row, both
 * branches of a ternary included) and each `logAuthEvent(...)` name.
 */
function eventNamesIn(source: string): string[] {
  const names = new Set<string>();
  for (const match of source.matchAll(/\bevent:\s*([^\n]+)/g)) {
    for (const name of (match[1] ?? '').matchAll(QUOTED_NAME))
      names.add(name[1] ?? '');
  }
  for (const match of source.matchAll(/logAuthEvent\(\s*\w+,\s*'([^']+)'/g))
    names.add(match[1] ?? '');
  return [...names];
}

describe('the map from earlier event names to registered types', () => {
  it('finds an old name in either shape it was written in', () => {
    // A guard on the search itself: the test below expects it to find nothing.
    expect(
      eventNamesIn(
        "create({ event: ok ? 'user.login.success' : 'user.login.failure' })"
      )
    ).toEqual(['user.login.success', 'user.login.failure']);
    expect(
      eventNamesIn("logAuthEvent(fastify, 'user.register.success', {})")
    ).toEqual(['user.register.success']);
  });

  // Since #458 no audit row is written: the server and the suspension tool
  // record events, and the audit names live on only as the input of the
  // backfill (migration 0031, whose own test keeps its copy of the map equal
  // to this one). The last names that were only logged went with the password
  // routes (#711).
  it('finds no old name written anywhere any more', () => {
    const written = [
      'apps/auth-server/src',
      'libs/infra/db/src/scripts',
    ].flatMap((dir) =>
      sourceFiles(join(REPO_ROOT, dir)).flatMap((file) =>
        eventNamesIn(readFileSync(file, 'utf8')).map(
          (name) => `${name} (${relative(REPO_ROOT, file)})`
        )
      )
    );
    expect(written).toEqual([]);
  });

  it('maps each name once, to a registered type', () => {
    const names = LEGACY_EVENT_MAP.map((mapping) => mapping.event);
    expect(new Set(names).size).toBe(names.length);
    for (const mapping of LEGACY_EVENT_MAP) {
      expect(getEventType(mapping.type), mapping.event).toBeDefined();
    }
  });

  it('implies only data members that the type declares, with values it accepts', () => {
    for (const mapping of LEGACY_EVENT_MAP) {
      const definition = getEventType(mapping.type);
      for (const [member, value] of Object.entries(mapping.data ?? {})) {
        const schema = definition?.data.shape[member];
        expect(schema, `${mapping.event}: ${member}`).toBeDefined();
        expect(
          schema?.safeParse(value).success,
          `${mapping.event}: ${member}=${value}`
        ).toBe(true);
      }
    }
  });

  it('records whether a name was an audit row or only a log line', () => {
    const logNames = LEGACY_EVENT_MAP.filter((m) => m.source === 'log').map(
      (m) => m.event
    );
    expect([...logNames].sort()).toEqual([
      'user.register.failure',
      'user.register.success',
    ]);
  });
});

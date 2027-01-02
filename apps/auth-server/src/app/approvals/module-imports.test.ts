import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * THE SHARED PARTS OF AN APPROVAL KNOW NO KIND OF APPROVAL (#1655).
 *
 * The admin API's security operations are one kind of approval among others.
 * What every kind shares imports nothing from `app/admin/`, by itself or
 * through a module it imports, so no other kind comes to depend on a rule of
 * the admin API.
 */

const APP_DIR = join(__dirname, '..');
const ADMIN_DIR = join(APP_DIR, 'admin');

/** Each relative path `file` quotes: whatever form of import names a module, it is one. */
const RELATIVE_PATH = /(['"`])(\.{1,2}(?:\/[^'"`\s]*)?)\1/g;

/** The path each relative module `file` names resolves to, without its extension. */
function importsOf(file: string): string[] {
  return [...readFileSync(file, 'utf8').matchAll(RELATIVE_PATH)].map(
    ([, , specifier]) => resolve(dirname(file), specifier ?? '')
  );
}

/** Each import of `app/admin/` in `entries` and in every module of the app they reach. */
function adminImports(entries: readonly string[]): {
  readonly reached: ReadonlySet<string>;
  readonly found: readonly string[];
} {
  const reached = new Set<string>();
  const found: string[] = [];
  const pending = [...entries];
  for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
    if (reached.has(file)) continue;
    reached.add(file);
    for (const target of importsOf(file)) {
      if (target === ADMIN_DIR || target.startsWith(`${ADMIN_DIR}${sep}`)) {
        found.push(
          `${relative(APP_DIR, file)} -> ${relative(APP_DIR, target)}`
        );
        continue;
      }
      const module = [`${target}.ts`, join(target, 'index.ts')].find(
        (candidate) => existsSync(candidate)
      );
      if (module !== undefined) pending.push(module);
    }
  }
  return { reached, found };
}

describe('the shared approval module (#1655)', () => {
  it('imports nothing from the admin API', () => {
    const { reached, found } = adminImports(
      readdirSync(__dirname)
        .filter((name) => name.endsWith('.ts'))
        .map((name) => join(__dirname, name))
    );
    expect(found).toEqual([]);
    // The walk reads the module's sources and follows what they import.
    expect(reached).toContain(join(__dirname, 'op-hash.ts'));
    expect(reached).toContain(
      join(APP_DIR, 'helpers', 'webauthn-relying-party.ts')
    );
  });

  it('is joined by the approvals of account operations, which know no rule of the admin API (#1665)', () => {
    const directory = join(APP_DIR, 'account-approvals');
    const { reached, found } = adminImports(
      readdirSync(directory)
        .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'))
        .map((name) => join(directory, name))
    );
    // Every event of the server names the approvals an admin operation ran on.
    expect(found).toEqual(['helpers/user-events.ts -> admin/applied-change']);
    expect(reached).toContain(join(__dirname, 'op-hash.ts'));
  });

  it('would be caught importing it, directly or through another module', () => {
    expect(
      adminImports([join(APP_DIR, 'helpers', 'approval-page.ts')]).found
    ).toContain('helpers/approval-page.ts -> admin/approvals/engine');
  });
});

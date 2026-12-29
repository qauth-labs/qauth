import { describe, expect, it } from 'vitest';

import {
  grantsOfGuide,
  grantsOfMap,
  missingFromGuide,
  statementOf,
  withFileImports,
} from './lib.mjs';

const ROLES = ['web', 'api'];

describe('the upgrade-grants check', () => {
  it('lists every table, column and function grant of a map', () => {
    const grants = grantsOfMap({
      TABLE_GRANTS: { roles: { api: ['SELECT', 'INSERT'] } },
      COLUMN_GRANTS: { realms: { web: ['id'] } },
      FUNCTION_GRANTS: { '"f"(uuid, text[])': ['web'] },
    });
    expect([...grants]).toEqual([
      'SELECT roles api',
      'INSERT roles api',
      'SELECT realms.id web',
      'EXECUTE "f"(uuid, text[]) web',
    ]);
  });

  it('reads the statements of the guide: lists, columns, line breaks and every role', () => {
    const guide = [
      '```sql',
      'GRANT SELECT, DELETE ON "a", "b" TO <web_role>, <api_role>;',
      'GRANT SELECT ("id", "type")',
      '  ON TABLE "c" TO <api_role>;',
      'GRANT EXECUTE ON FUNCTION "f"(uuid, text[], bigint), "g"() TO <role>;',
      '```',
    ].join('\n');
    expect([...grantsOfGuide(guide, ROLES)].sort()).toEqual(
      [
        'SELECT a web',
        'DELETE a web',
        'SELECT b web',
        'DELETE b web',
        'SELECT a api',
        'DELETE a api',
        'SELECT b api',
        'DELETE b api',
        'SELECT c.id api',
        'SELECT c.type api',
        'EXECUTE "f"(uuid, text[], bigint) web',
        'EXECUTE "g"() web',
        'EXECUTE "f"(uuid, text[], bigint) api',
        'EXECUTE "g"() api',
      ].sort()
    );
  });

  it('does not take a grant named in prose for a statement', () => {
    expect(
      grantsOfGuide('Then `GRANT SELECT ON "a" TO <web_role>;` helps.', ROLES)
        .size
    ).toBe(0);
  });

  it('reports what is new and not in the guide, and nothing the release had', () => {
    const missing = missingFromGuide({
      released: new Set(['SELECT old api', 'SELECT narrowed api']),
      current: new Set([
        'SELECT old api',
        'SELECT narrowed.id api',
        'SELECT told api',
        'SELECT columns.id api',
        'INSERT told api',
        'EXECUTE "f"(uuid) web',
      ]),
      guide: new Set(['SELECT told api', 'SELECT columns api']),
    });
    expect(missing).toEqual(['INSERT told api', 'EXECUTE "f"(uuid) web']);
  });

  it('prints a missing grant as a statement the guide parser reads back', () => {
    for (const grant of [
      'INSERT a api',
      'SELECT a.id web',
      'EXECUTE "f"(uuid, text[]) web',
    ]) {
      expect([...grantsOfGuide(statementOf(grant), ROLES)]).toEqual([grant]);
    }
  });

  it('names the file of each relative import, and leaves packages alone', () => {
    expect(
      withFileImports("import { a } from './roles';\nimport b from '../x.ts';")
    ).toBe("import { a } from './roles.ts';\nimport b from '../x.ts';");
    expect(withFileImports("import fs from 'node:fs';")).toBe(
      "import fs from 'node:fs';"
    );
  });
});

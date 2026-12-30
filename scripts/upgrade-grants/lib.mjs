/**
 * The rules of the upgrade-grants check: which grants of the grants map
 * (`libs/infra/db/src/lib/database-users/grants-map.ts`) are new since the
 * last release, and which `GRANT` statements the upgrade guide holds.
 *
 * A grant is one string, so the two sides compare as sets:
 *
 *   SELECT <table> <role>            a privilege on a whole table
 *   SELECT <table>.<column> <role>   a read of one column
 *   EXECUTE <signature> <role>       a function, as `GRANT` spells it
 */

const PRIVILEGE = /\b(SELECT|INSERT|UPDATE|DELETE)\b\s*(?:\(([^)]*)\))?/g;
const GRANT =
  /^[ \t]*GRANT\s+([^;]+?)\s+ON\s+(?:(TABLE|FUNCTION)\s+)?([^;]+?)\s+TO\s+([^;]+);/gm;
const FUNCTION = /"[^"]+"\([^)]*\)/g;

const unquoted = (name) => name.trim().replaceAll('"', '');
const signature = (text) => text.replace(/\s+/g, ' ').trim();

/**
 * Every grant of a map.
 *
 * @param {{TABLE_GRANTS: object, COLUMN_GRANTS: object, FUNCTION_GRANTS: object}} map
 * @returns {Set<string>}
 */
export function grantsOfMap({ TABLE_GRANTS, COLUMN_GRANTS, FUNCTION_GRANTS }) {
  const grants = new Set();
  for (const [table, roles] of Object.entries(TABLE_GRANTS)) {
    for (const [role, privileges] of Object.entries(roles)) {
      for (const privilege of privileges)
        grants.add(`${privilege} ${table} ${role}`);
    }
  }
  for (const [table, roles] of Object.entries(COLUMN_GRANTS)) {
    for (const [role, columns] of Object.entries(roles)) {
      for (const column of columns)
        grants.add(`SELECT ${table}.${column} ${role}`);
    }
  }
  for (const [fn, roles] of Object.entries(FUNCTION_GRANTS)) {
    for (const role of roles) grants.add(`EXECUTE ${signature(fn)} ${role}`);
  }
  return grants;
}

/**
 * Every grant the `GRANT` statements of a page give. `<web_role>` names the
 * role `web`; `<role>` stands for every role.
 *
 * @param {string} markdown
 * @param {readonly string[]} allRoles
 * @returns {Set<string>}
 */
export function grantsOfGuide(markdown, allRoles) {
  const grants = new Set();
  for (const [, privileges, kind, objects, grantees] of markdown.matchAll(
    GRANT
  )) {
    const roles = /<role>/.test(grantees)
      ? allRoles
      : [...grantees.matchAll(/<(\w+)_role>/g)].map((match) => match[1]);
    for (const role of roles) {
      if (kind === 'FUNCTION') {
        for (const [fn] of objects.matchAll(FUNCTION)) {
          grants.add(`EXECUTE ${signature(fn)} ${role}`);
        }
        continue;
      }
      for (const table of objects.split(',').map(unquoted)) {
        for (const [, privilege, columns] of privileges.matchAll(PRIVILEGE)) {
          if (columns === undefined)
            grants.add(`${privilege} ${table} ${role}`);
          else {
            for (const column of columns.split(',').map(unquoted)) {
              grants.add(`${privilege} ${table}.${column} ${role}`);
            }
          }
        }
      }
    }
  }
  return grants;
}

/**
 * The grants the current map has, the released one lacks and the guide does
 * not give. A column's read is given by its table's too.
 *
 * @param {{released: Set<string>, current: Set<string>, guide: Set<string>}} sides
 * @returns {string[]}
 */
export function missingFromGuide({ released, current, guide }) {
  const held = (grants, grant) =>
    grants.has(grant) ||
    grants.has(grant.replace(/^SELECT (\w+)\.\w+ /, 'SELECT $1 '));
  return [...current].filter(
    (grant) => !held(released, grant) && !held(guide, grant)
  );
}

/** A missing grant as the statement the guide needs. */
export function statementOf(grant) {
  const role = `<${grant.slice(grant.lastIndexOf(' ') + 1)}_role>`;
  const [, privilege, object] = /^(\w+) (.*) \w+$/.exec(grant);
  if (privilege === 'EXECUTE')
    return `GRANT EXECUTE ON FUNCTION ${object} TO ${role};`;
  const [table, column] = object.split('.');
  const columns = column === undefined ? '' : ` ("${column}")`;
  return `GRANT ${privilege}${columns} ON TABLE "${table}" TO ${role};`;
}

/**
 * TypeScript source whose relative imports name their file, so Node loads it
 * from a folder outside the workspace.
 */
export function withFileImports(source) {
  return source.replace(
    /(from\s+['"])(\.{1,2}\/[^'"]+?)(?:\.ts)?(['"])/g,
    '$1$2.ts$3'
  );
}

import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { EXPERIMENTAL_OPERATIONS } from './fixtures/experimental';

/**
 * Every OAuth and discovery operation the server publishes has a wire test
 * (#519): each `/oauth/*` and `/.well-known/*` operation of the published
 * OpenAPI document is called by at least one `*.wire.test.ts`, through a
 * `call('METHOD /path', …)` or `operationUrl('METHOD /path', …)` literal, or
 * is experimental, and `suites/experimental/` checks that a default
 * deployment answers it as a route that does not exist.
 *
 * And every operation of the Authority Tree's own routes has a test on the server
 * that serves them (#1739): a title in `suites/authority-tree/` that tags it. Those
 * operations are experimental, which `scripts/wire-coverage.mjs` exempts.
 *
 * Reads the document as a file and the suites as text; it sends no request,
 * so it runs with the unit suite and fails a pull request that adds such an
 * operation without a wire test.
 */

const SOURCE_ROOT = dirname(fileURLToPath(import.meta.url));
const SUITES_ROOT = join(SOURCE_ROOT, 'suites');
const OPENAPI_DOCUMENT = join(
  SOURCE_ROOT,
  '../../docs-site/public/openapi.json'
);

/** The paths whose every operation needs a wire test. */
const COVERED_PREFIXES = ['/oauth/', '/.well-known/'];

const HTTP_METHODS = [
  'get',
  'put',
  'post',
  'delete',
  'patch',
  'head',
  'options',
];

/** `call('POST /oauth/token'` or `operationUrl('GET /oauth/authorize'`, with either quote. */
const OPERATION_LITERAL =
  /\b(?:call|operationUrl)\(\s*(['"`])((?:GET|POST|PUT|PATCH|DELETE) \/[^'"`]*)\1/g;

/**
 * The paths of an Authority Tree's own routes: of its nodes, and of the person it acts
 * for. Not `/agents`, the agents a person keeps (#1664): a tree may root in one (#1696),
 * and none of those routes shows or ends a tree.
 */
const AUTHORITY_TREE_PATH = /^\/agent\/|\/agent-(?:sessions|tokens)(?:\/|$)/;

/**
 * The operation tags a title starts with, `'[POST /oauth/token] [GET /a/{id}] …'`, as
 * the suite's README has it. `scripts/operation-tag.mjs` has the grammar of one tag.
 */
const TITLE_TAGS =
  /(?<=['"`])(?:\[(?:GET|POST|PUT|PATCH|DELETE) \/[^\s[\]]*\] ?)+/g;

/** A `describe` or `it` that does not run, or not always: its tag would stand for nothing. */
const TURNED_OFF =
  /\b(?:describe|it|test)(?:\.\w+)*\.(?:skip|skipIf|runIf|todo)\b/g;

/** Every operation of the published document, as `METHOD /path`. */
function publishedOperations(): string[] {
  const document = JSON.parse(readFileSync(OPENAPI_DOCUMENT, 'utf8')) as {
    paths: Record<string, Record<string, unknown>>;
  };
  return Object.entries(document.paths).flatMap(([path, item]) =>
    Object.keys(item)
      .filter((key) => HTTP_METHODS.includes(key))
      .map((method) => `${method.toUpperCase()} ${path}`)
  );
}

function wireTestFiles(directory: string = SUITES_ROOT): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return wireTestFiles(path);
    return entry.name.endsWith('.wire.test.ts') ? [path] : [];
  });
}

/** The operations each wire test file calls by literal, keyed by the operation. */
function calledOperations(): Map<string, string[]> {
  const called = new Map<string, string[]>();
  for (const file of wireTestFiles()) {
    const source = readFileSync(file, 'utf8');
    for (const [, , operation = ''] of source.matchAll(OPERATION_LITERAL)) {
      const files = called.get(operation) ?? [];
      files.push(relative(SOURCE_ROOT, file));
      called.set(operation, files);
    }
  }
  return called;
}

/** Everything in the tests of `suites/authority-tree/` that `pattern` finds. */
const inAuthorityTree = (pattern: RegExp): string[] =>
  wireTestFiles(join(SUITES_ROOT, 'authority-tree')).flatMap(
    (file) => readFileSync(file, 'utf8').match(pattern) ?? []
  );

/** The operations the titles of `suites/authority-tree/` tag. */
const taggedByAuthorityTree = (): Set<string> =>
  new Set(
    inAuthorityTree(TITLE_TAGS).flatMap((tags) =>
      tags.trim().slice(1, -1).split('] [')
    )
  );

const pathOf = (operation: string): string =>
  operation.slice(operation.indexOf(' ') + 1);

function isCovered(operation: string): boolean {
  const path = pathOf(operation);
  return COVERED_PREFIXES.some((prefix) => path.startsWith(prefix));
}

describe('wire coverage of the published OAuth and discovery operations', () => {
  it('finds the operations and the wire tests it compares', () => {
    expect(publishedOperations()).toContain('POST /oauth/token');
    expect(wireTestFiles().length).toBeGreaterThan(5);
    expect(calledOperations().size).toBeGreaterThan(5);
  });

  it('has a wire test for every /oauth/* and /.well-known/* operation of the published document', () => {
    const called = calledOperations();
    const experimental = new Set(EXPERIMENTAL_OPERATIONS);

    const missing = publishedOperations()
      .filter(isCovered)
      .filter(
        (operation) => !called.has(operation) && !experimental.has(operation)
      );

    expect(missing, 'operations no wire test calls').toEqual([]);
  });

  it('names only operations the published document has', () => {
    const published = new Set(publishedOperations());

    const unknown = [...calledOperations().keys()].filter(
      (operation) => !published.has(operation)
    );

    expect(unknown, 'call() literals that name no published operation').toEqual(
      []
    );
  });

  it('checks every experimental operation in the experimental suite', () => {
    const source = readFileSync(
      join(SUITES_ROOT, 'experimental/experimental-hidden.wire.test.ts'),
      'utf8'
    );

    expect(source).toMatch(/\bEXPERIMENTAL_OPERATIONS\.map\(/);
  });
});

describe("wire coverage of the Authority Tree's routes", () => {
  it('has a tagged test in suites/authority-tree for every operation of the published document', () => {
    const operations = publishedOperations().filter((operation) =>
      AUTHORITY_TREE_PATH.test(pathOf(operation))
    );
    // One of each of the three, so that a path that moved is not one less to check.
    expect(operations).toEqual(
      expect.arrayContaining([
        'POST /agent/v1-rc.0/tokens/{jti}/revoke',
        'GET /account/v1-rc.1/agent-sessions',
        'POST /account/v1-rc.1/agent-tokens/{jti}/revoke',
      ])
    );

    const tagged = taggedByAuthorityTree();
    const missing = operations.filter((operation) => !tagged.has(operation));

    expect(missing, 'operations no title tags').toEqual([]);
  });

  // The coverage script asks for a passing test of a stable operation, and asks for
  // none of these. So a case that is turned off has to show here.
  it('turns none of those tests off', () => {
    expect(inAuthorityTree(TURNED_OFF)).toEqual([]);
  });

  it('tags only operations the published document has', () => {
    const published = new Set(publishedOperations());
    const tagged = [...taggedByAuthorityTree()];

    expect(tagged).toContain('POST /oauth/token');
    expect(
      tagged.filter((operation) => !published.has(operation)),
      'tags that name no published operation'
    ).toEqual([]);
  });
});

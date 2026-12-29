import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApprovalFactor } from './testing/approval-factor';

/**
 * THE TEST-ONLY APPROVAL FACTOR IS NOT PART OF A PRODUCTION SERVER (#623).
 *
 * The approval page verifies an approver with the passkey factor
 * (`app/admin/approvals/webauthn-factor.ts`). The test-only factor
 * (`testing/approval-factor.ts`) stands in for it in tests, and is kept out
 * of a production server three ways, each pinned here:
 *
 * - no module the server loads, from `main.ts` through every static and
 *   dynamic import, reaches `src/testing`;
 * - the image holds the build output alone (`Dockerfile`), and no program of
 *   the build bundles a module of `src/testing` (`bundle.test.ts`);
 * - under `NODE_ENV=production` the factor is never built, and the app
 *   refuses it as an option unless `NODE_ENV` is `test`.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const SRC_DIR = __dirname;
const TESTING_DIR = join(SRC_DIR, 'testing');
const MAIN = join(SRC_DIR, 'main.ts');

/** The `.ts` file a relative specifier names, or `undefined` for a package. */
function resolveImport(from: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.')) return undefined;
  const base = resolve(dirname(from), specifier);
  return [`${base}.ts`, join(base, 'index.ts')].find((candidate) =>
    existsSync(candidate)
  );
}

/** Every relative module `file` names: imports, re-exports, `import()` and `require()`. */
function importsOf(file: string): string[] {
  const source = compiler.createSourceFile(
    file,
    readFileSync(file, 'utf8')
  ).sourceFile;
  const specifiers: string[] = [];
  const visit = (node: ts.Node): void => {
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier !== undefined &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      specifiers.push(node.moduleSpecifier.text);
    }
    if (
      ts.isCallExpression(node) &&
      (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node.expression) &&
          node.expression.text === 'require'))
    ) {
      const [argument] = node.arguments;
      if (argument !== undefined && ts.isStringLiteralLikeNode(argument)) {
        specifiers.push(argument.text);
      }
    }
    node.forEachChild(visit);
  };
  visit(source);
  return specifiers.flatMap((specifier) => {
    const target = resolveImport(file, specifier);
    return target === undefined ? [] : [target];
  });
}

/** Every source file of the app reachable from `entry`. */
function reachableFrom(entry: string): Set<string> {
  const seen = new Set<string>();
  const pending = [entry];
  while (pending.length > 0) {
    const file = pending.pop() as string;
    if (seen.has(file)) continue;
    seen.add(file);
    pending.push(...importsOf(file));
  }
  return seen;
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('the test-only approval factor in production (#623)', () => {
  // It parses every module the server loads, which takes more than the
  // default 5 s under CI's coverage run, as the other whole-app scans do.
  it('is reached by no module the server loads', () => {
    const reached = reachableFrom(MAIN);
    // The walk follows the app: the passkey factor, built in app.ts, and a
    // route module loaded by a dynamic import are on it.
    expect(reached).toContain(
      join(SRC_DIR, 'app', 'admin', 'approvals', 'webauthn-factor.ts')
    );
    expect(reached).toContain(join(SRC_DIR, 'app', 'routes', 'approvals.ts'));
    const testSupport = [...reached]
      .filter((file) => file.startsWith(`${TESTING_DIR}${sep}`))
      .map((file) => relative(SRC_DIR, file));
    expect(testSupport).toEqual([]);
  }, 60_000);

  it('does not reach the image with the sources: its runner copies the build output and the CA certificates alone', () => {
    const dockerfile = readFileSync(join(SRC_DIR, '..', 'Dockerfile'), 'utf8');
    const runner = dockerfile.slice(dockerfile.indexOf(' AS runner'));
    const copied = [...runner.matchAll(/^COPY (?:--\S+ )*(\S+) /gm)].map(
      ([, source]) => source
    );
    expect(copied).toEqual([
      '/etc/ssl/certs/ca-certificates.crt',
      '/app/dist/apps/auth-server/',
    ]);
  });

  it('is never built under NODE_ENV=production', () => {
    vi.stubEnv('NODE_ENV', 'production');
    expect(() => createTestApprovalFactor()).toThrow(
      'never built in production'
    );
  });

  it('is refused as an option of the app unless NODE_ENV is test, and main.ts never passes it', () => {
    const app = readFileSync(join(SRC_DIR, 'app', 'app.ts'), 'utf8');
    expect(app).toMatch(
      /if \(approvalFactorTestSupport !== undefined && env\.NODE_ENV !== 'test'\) \{\s*throw new Error\(/
    );
    const main = readFileSync(MAIN, 'utf8');
    expect(main).not.toMatch(/approvalFactor/);
  });
});

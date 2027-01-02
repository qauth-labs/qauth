import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { CONFIG_KEY_REGISTRY } from '@qauth-labs/server-config';
import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

import {
  type ApiDocument,
  coverageProblems,
  decisionIds,
  readCoverage,
  type Setting,
  threatIds,
  threatModelProblems,
  TREE_OWNER,
  TREE_SWITCH,
} from './authority-tree-coverage';
import { REPO_ROOT } from './workspace';

/**
 * The Authority Tree in the security records (#1738): every threat of ADR-014
 * and every decision of ADR-015 and ADR-016 has a section in
 * `docs/security/authority-tree-tests.md`, every test that page names is in its
 * file, and the threat model names every route and setting that the tree adds.
 * `authority-tree-coverage.ts` has the rules. Each is broken below on a copy of
 * the real documents, so that a rule that checks nothing fails here.
 */

/** The TypeScript compiler, a process of its own: it parses the test files. */
const compiler = new API();
afterAll(() => compiler.close());

const read = (path: string): string =>
  readFileSync(join(REPO_ROOT, path), 'utf8');
const readDocument = (path: string) => JSON.parse(read(path)) as ApiDocument;

const PAGE = read('docs/security/authority-tree-tests.md');
const THREAT_MODEL = read('docs/security/threat-model.md');
const IDS = [
  ...threatIds(read('docs/adr/014-agent-authority-tree.md')),
  ...decisionIds('015', read('docs/adr/015-agent-tree-hardening.md')),
  ...decisionIds('016', read('docs/adr/016-agent-platform-bindings.md')),
];
const MAXIMAL = readDocument('apps/docs-site/public/openapi.json');
const BY_DEFAULT = readDocument('stable-surface/openapi.json');
const SETTINGS: readonly Setting[] = CONFIG_KEY_REGISTRY;
const EXPORTER = read('apps/auth-server/src/openapi-export.ts');

/** What switches a test or a suite off, as a modifier of its call or as an option of it. */
const OFF = new Set(['skip', 'skipIf', 'runIf', 'todo', 'fails']);

/** The name a call starts with and the properties after it: `it.each(…)` is `it`, `each`. */
function calleeOf(node: ts.Expression): string[] {
  if (ts.isIdentifier(node)) return [node.text];
  if (ts.isPropertyAccessExpression(node))
    return [...calleeOf(node.expression), node.name.text];
  if (ts.isCallExpression(node)) return calleeOf(node.expression);
  if (ts.isTaggedTemplateExpression(node)) return calleeOf(node.tag);
  return [];
}

/**
 * The titles of the tests in `text`, as written: the placeholders of `it.each`
 * and of a template stay. A test that is switched off holds nothing, so it has
 * none, and neither has one in a suite that is: one that is skipped, also on a
 * condition, that is still to be written, or that is expected to fail.
 */
function testTitles(file: string, text: string): string[] {
  const source = compiler.createSourceFile(file, text).sourceFile;
  const titles: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const [name = '', ...modifiers] = calleeOf(node.expression);
      const known = ['describe', 'it', 'test'].includes(name);
      const options = node.arguments[1];
      const named = [
        ...modifiers,
        ...(options !== undefined && ts.isObjectLiteralExpression(options)
          ? options.properties.flatMap((each) =>
              ts.isSpreadAssignment(each) ? [] : [each.name.getText(source)]
            )
          : []),
      ];
      if (known && named.some((each) => OFF.has(each))) return;
      const title = node.arguments[0];
      if (known && name !== 'describe' && title !== undefined) {
        if (
          ts.isStringLiteral(title) ||
          ts.isNoSubstitutionTemplateLiteral(title)
        )
          titles.push(title.text);
        else if (ts.isTemplateExpression(title))
          titles.push(title.getText(source).slice(1, -1));
      }
    }
    node.forEachChild(visit);
  };
  visit(source);
  return titles;
}

const titlesByFile = new Map<string, readonly string[] | undefined>();

/** The titles of the tests of a file of the repository. */
function titlesOf(file: string): readonly string[] | undefined {
  if (!titlesByFile.has(file)) {
    const isTest = /^(?:apps|libs)\/.+\.test\.tsx?$/.test(file);
    titlesByFile.set(
      file,
      isTest && existsSync(join(REPO_ROOT, file))
        ? testTitles(file, read(file))
        : undefined
    );
  }
  return titlesByFile.get(file);
}

/** `text` with `from`, which is in it once, as `to`. */
function changed(text: string, from: string, to: string): string {
  expect(text.split(from), from).toHaveLength(2);
  return text.replace(from, () => to);
}

describe('the tests of the Authority Tree', () => {
  it('reads the threats and the decisions of the three records', () => {
    expect(IDS.filter((id) => id.startsWith('T'))).toEqual(
      Array.from({ length: 8 }, (_, at) => `T${at + 1}`)
    );
    expect(IDS.filter((id) => id.startsWith('015-'))).toHaveLength(11);
    expect(IDS.filter((id) => id.startsWith('016-'))).toHaveLength(6);
  });

  it('has a line for each, and each test it names exists', () => {
    expect(coverageProblems(PAGE, IDS, titlesOf)).toEqual([]);
  });

  it('fails when any one line is removed', () => {
    const lines = PAGE.split(
      /^(?=- \*\*(?:T\d+|\d{3}-\d+)\.\d+\*\* |#{1,3} )/m
    );
    const numbered = lines.flatMap((text, at) =>
      text.startsWith('- **') ? [at] : []
    );
    expect(numbered).toHaveLength(
      [...readCoverage(PAGE).sections.values()].flat().length
    );
    for (const at of numbered)
      expect(
        coverageProblems(
          lines.filter((_, other) => other !== at).join(''),
          IDS,
          titlesOf
        ),
        lines[at]
      ).not.toEqual([]);
  });

  it('fails when a record gets a threat or a decision, or a section has none', () => {
    expect(coverageProblems(PAGE, [...IDS, 'T9', '016-7'], titlesOf)).toEqual([
      'T9 has no section',
      '016-7 has no section',
    ]);
    expect(
      coverageProblems(
        PAGE,
        IDS.filter((id) => id !== 'T8'),
        titlesOf
      )
    ).toEqual(['T8 is no threat or decision of the records']);
  });

  it('fails when a named test is renamed, skipped or there twice, or its file is gone', () => {
    const file = 'apps/auth-server/src/app/spawn-assertion.integration.test.ts';
    const title = 'moves no token to another key without an assertion';
    const problemsWith = (titles: readonly string[] | undefined) =>
      coverageProblems(PAGE, IDS, (each) =>
        each === file ? titles : titlesOf(each)
      ).filter((problem) => problem.startsWith('T1.1 '));
    const source = read(file);
    const start = `it('${title}'`;
    const count = (titles: readonly string[]) =>
      `T1.1 names "${title}", and ${file} has ${titles.length} tests of that title`;

    expect(problemsWith(testTitles(file, source))).toEqual([]);
    for (const other of [
      `it('moves no token to a new key'`,
      `it.skip('${title}'`,
      `it.skipIf(true)('${title}'`,
      `it.runIf(false)('${title}'`,
      `it.fails('${title}'`,
      `it('${title}', { skip: true }`,
      `// it('${title}'`,
    ])
      expect(
        problemsWith(testTitles(file, changed(source, start, other)))
      ).toEqual([count([])]);
    for (const suite of ['describe.skip', 'describe.skipIf(true)'])
      expect(
        problemsWith(testTitles(file, source.replaceAll(/^describe/gm, suite)))
      ).toContain(count([]));
    expect(problemsWith([...(titlesOf(file) ?? []), title])).toEqual([
      count([title, title]),
    ]);
    expect(problemsWith(undefined)).toContain(
      `T1.1 names ${file}, which is no test file`
    );
  });
});

describe('a line of the page', () => {
  const problemsOf = (...held: string[]) =>
    coverageProblems(
      [
        '### T1: Chain splicing',
        '',
        '- **T1.1** A claim that goes on',
        '  over two lines.',
        ...held.map((each) => `  - ${each}`),
        '- **T1.2** Residual risk: none.',
      ].join('\n'),
      ['T1'],
      () => ['a title', 'of *all* `kinds`']
    );

  it('names a test, an issue or both', () => {
    expect(problemsOf('Test: `a.test.ts`, "a title"')).toEqual([]);
    expect(problemsOf('Test: `a.test.ts`, "of \\*all\\* `kinds`"')).toEqual([]);
    expect(problemsOf('Issue: #1698, the broker.')).toEqual([]);
    expect(
      problemsOf('Test: `a.test.ts`, "a title"', 'Issue: #1698, the broker.')
    ).toEqual([]);
  });

  it('without a test names an issue, or it is the residual risk', () => {
    const nothing =
      'T1.1 has no test, and names neither an issue nor a residual risk';
    const section = 'T1 has neither a test nor an issue';
    expect(problemsOf()).toEqual([nothing, section]);
    for (const other of [
      'Issue: to be filed.',
      'Issue: #1698',
      'Test: later',
      'Test: `a.test.ts`',
    ])
      expect(problemsOf(other)).toEqual([
        `T1.1 names neither a test nor an issue in "${other}"`,
        nothing,
        section,
      ]);
  });

  it('is the residual risk at the end of its section, and has the next number', () => {
    const page = (...lines: string[]) =>
      coverageProblems(
        ['### ADR-015 Decision 3: A title', '', ...lines].join('\n'),
        ['015-3'],
        () => []
      );
    const issue = (id: string) =>
      `- **${id}** A claim.\n  - Issue: #1698, the broker.`;
    const noEnd = '015-3 does not end with the residual risk';

    expect(
      page(issue('015-3.1'), '- **015-3.2** Residual risk: none.')
    ).toEqual([]);
    expect(page(issue('015-3.1'))).toEqual([noEnd]);
    expect(page(issue('015-3.1'), '- **015-3.2** Residual risk:')).toContain(
      noEnd
    );
    expect(
      page(issue('015-3.1'), '- **015-3.3** Residual risk: none.')
    ).toEqual([
      '015-3.2 is missing: "- **015-3.3** Residual risk: none." is there',
    ]);
  });

  it('is not the only one of its section when it is the residual risk', () => {
    expect(
      coverageProblems(
        '### T1: A title\n\n- **T1.1** Residual risk: none.',
        ['T1'],
        () => []
      )
    ).toEqual(['T1 has neither a test nor an issue']);
  });
});

describe('the Authority Tree in the threat model', () => {
  const problemsWith = (
    change: Partial<Parameters<typeof threatModelProblems>[0]> = {}
  ) =>
    threatModelProblems({
      threatModel: THREAT_MODEL,
      maximal: MAXIMAL,
      byDefault: BY_DEFAULT,
      settings: SETTINGS,
      exporter: EXPORTER,
      ...change,
    });
  /** The maximal API document with one more operation. */
  const withRoute = (method: string, path: string): ApiDocument => ({
    paths: { ...MAXIMAL.paths, [path]: { [method]: {} } },
  });

  it('has every route and every setting that is on only with it', () => {
    expect(CONFIG_KEY_REGISTRY.map(({ owner }) => owner)).toContain(TREE_OWNER);
    expect(problemsWith()).toEqual([]);
  });

  it('fails when a route of a switch is in the API document and not in it', () => {
    // Under an API that is always on, under the tree's own, and under none.
    for (const path of [
      '/account/v1-rc.1/agent-approvals',
      '/agent/v1-rc.0/actions',
      '/agent-approvals/{approvalId}',
    ])
      expect(problemsWith({ maximal: withRoute('get', path) })).toEqual([
        `GET ${path} is served only while a switch is on, and is not named`,
      ]);
    // Another method of a path it names is another route.
    const path = '/account/v1-rc.1/agent-sessions/{treeId}';
    expect(
      problemsWith({
        maximal: {
          paths: {
            ...MAXIMAL.paths,
            [path]: { ...MAXIMAL.paths?.[path], delete: {} },
          },
        },
      })
    ).toEqual([
      `DELETE ${path} is served only while a switch is on, and is not named`,
    ]);
  });

  it('takes the routes of another switch by the pattern in its row', () => {
    expect(
      problemsWith({ maximal: withRoute('get', '/ssf/streams/{id}') })
    ).toEqual([]);
  });

  it('fails when it names a route that is gone, or that is always on', () => {
    const op = 'POST /agent/v1-rc.0/tokens/{jti}/revoke';
    const row = `| \`${op}\``;
    expect(
      problemsWith({
        threatModel: changed(THREAT_MODEL, row, `${row} \`POST /oauth/token\``),
      })
    ).toEqual(['POST /oauth/token is named, and no switch turns it on']);
    const { ['/agent/v1-rc.0/tokens/{jti}/revoke']: _gone, ...paths } =
      MAXIMAL.paths ?? {};
    expect(problemsWith({ maximal: { paths } })).toEqual([
      `${op} is named, and no switch turns it on`,
    ]);
  });

  it('fails when a setting of the tree is not in it, or a switch is in no row', () => {
    const setting = (fields: Partial<Setting>): Setting => ({
      name: 'REMOTE_APPROVAL_ENABLED',
      owner: 'accounts',
      default: 'false',
      docs: `Does nothing unless \`${TREE_SWITCH}\` is on.`,
      ...fields,
    });
    const added = (fields: Partial<Setting>) =>
      problemsWith({ settings: [...SETTINGS, setting(fields)] });

    expect(added({})).toEqual([
      'REMOTE_APPROVAL_ENABLED is a setting of the tree, and is not named',
      'REMOTE_APPROVAL_ENABLED is off by default, and is in no row',
      'REMOTE_APPROVAL_ENABLED is not on in the maximal API document',
    ]);
    expect(added({ owner: TREE_OWNER, default: '3', docs: '' })).toEqual([
      'REMOTE_APPROVAL_ENABLED is a setting of the tree, and is not named',
    ]);
    expect(added({ docs: 'Of another part.' })).toEqual([]);
    expect(
      problemsWith({
        threatModel: THREAT_MODEL.replace(
          new RegExp(`^\\| \`${TREE_SWITCH}\`.*\\n`, 'gm'),
          ''
        ),
      })
    ).toContain(`${TREE_SWITCH} is off by default, and is in no row`);
  });
});

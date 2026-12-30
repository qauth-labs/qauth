import { execFileSync, spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import {
  assert,
  beforeAll,
  describe,
  expect,
  it,
  onTestFinished,
} from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The guide of the graphs, `graphs/README.md`, does what it says (#570).
 *
 * Its example passes what `graphs:check` runs, and the failure it shows is the one its edit gives. The
 * commands it names are targets of the workspace, and the delurio it names and links to is the pinned
 * one. A block of the example is marked by the file it is saved as, after its language:
 * ```` ```yaml graphs/domain/consent-revoke.yaml ````.
 */

const guide = readFileSync(join(REPO_ROOT, 'graphs/README.md'), 'utf8');

const DELURIO = dirname(
  createRequire(__filename).resolve('@delurio/cli/package.json')
);

/** The code blocks of the guide: what follows the language on the fence, and the text. */
const blocks = [...guide.matchAll(/^```(\w+)(?: (\S+))?\n(.*?)^```$/gms)].map(
  ([, language = '', file, text = '']) => ({ language, file, text })
);

/** The example, by the file each block is saved as. */
const example = new Map(
  blocks.flatMap(({ file, text }) =>
    file === undefined ? [] : [[file, text] as const]
  )
);

const FLOW = 'graphs/flows/account/revoke-consent';

describe('the example of the graph guide', () => {
  /**
   * What `graphs:check` says of some files, saved beside the domain and the kits of the repository:
   * delurio's checker, and the rules of the domain it lacks. The other flows are left out, as the
   * example meets none of them and they take most of the check's time.
   */
  function check(files: ReadonlyMap<string, string>) {
    const root = mkdtempSync(join(tmpdir(), 'qauth-graph-guide-'));
    onTestFinished(() => {
      rmSync(root, { recursive: true, force: true });
    });
    for (const shared of ['graphs/domain', 'graphs/kits']) {
      cpSync(join(REPO_ROOT, shared), join(root, shared), { recursive: true });
    }
    for (const [file, text] of files) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), text);
    }
    const run = (...args: string[]) => {
      const { status, stdout, stderr } = spawnSync(process.execPath, args, {
        cwd: root,
        encoding: 'utf8',
      });
      return { status, output: `${stdout}${stderr}` };
    };
    return {
      delurio: run(
        ...[join(DELURIO, 'js/cli.js'), 'check', 'graphs', '--strict'],
        ...['--app', REPO_ROOT]
      ),
      domain: run(
        join(REPO_ROOT, 'scripts/graph-domain/check.mjs'),
        join(root, 'graphs')
      ),
    };
  }

  /** The example with the field of "Reading a failure", and with more in place of a text of it. */
  function withField(
    ...edits: readonly (readonly [file: string, from: string, to: string])[]
  ) {
    const field = blocks.find(
      ({ language, file, text }) =>
        language === 'yaml' && file === undefined && text.startsWith('nodes:\n')
    );
    assert.isDefined(field, 'the guide shows the field to add');
    const files = new Map(example);
    for (const [file, from, to] of [
      [`${FLOW}/ui.yaml`, 'nodes:\n', field.text],
      ...edits,
    ]) {
      const text = files.get(file) ?? '';
      expect(text.split(from), `${file} holds ${from} once`).toHaveLength(2);
      files.set(
        file,
        text.replace(from, () => to)
      );
    }
    return files;
  }

  it('is a flow, its screens, their words and an overlay, each named in the text above it', () => {
    expect([...example.keys()].sort()).toEqual([
      'graphs/domain/consent-revoke.yaml',
      `${FLOW}/catalog/en.json`,
      `${FLOW}/flow.yaml`,
      `${FLOW}/ui.yaml`,
    ]);
    for (const file of example.keys()) {
      const above = guide
        .slice(0, guide.indexOf(` ${file}\n`))
        .split('\n\n')
        .at(-2);
      expect(above).toContain(`\`${file}\``);
    }
  });

  it('is marked on every block of the guide that is a whole graph', () => {
    const whole = blocks.filter(
      ({ text }) => /^schema: /m.test(text) && /^id: /m.test(text)
    );

    expect(whole).toHaveLength(3);
    expect(whole.filter(({ file }) => file === undefined)).toEqual([]);
  });

  it('is in no file of the repository, so a reader who saves it overwrites nothing', () => {
    expect(
      [...example.keys()].filter((file) => existsSync(join(REPO_ROOT, file)))
    ).toEqual([]);
  });

  it('passes graphs:check', () => {
    const { delurio, domain } = check(example);

    expect(delurio.output).toContain(
      'delurio check: 1 graph, 0 errors, 0 warnings'
    );
    expect(delurio.status).toBe(0);
    expect(domain.status, domain.output).toBe(0);
  });

  it('fails with the line the guide shows once the field is added', () => {
    const { delurio, domain } = check(withField());
    const findings = delurio.output
      .split('\n')
      .filter((line) => line.includes(': error: '));

    expect(findings).toHaveLength(1);
    expect(blocks).toContainEqual({
      language: 'text',
      file: undefined,
      text: `${findings.join('\n')}\n`,
    });
    expect(delurio.status).toBe(2);
    expect(domain.status, domain.output).toBe(0);
  });

  it('fails on the missing word, and passes again once the catalog has it', () => {
    const label = 'text: { key: Revoke.reason }';
    const word = '"Revoke.reason": "Why?"';
    expect(guide).toContain(`\`${label}\``);
    expect(guide).toContain(`\`${word}\``);
    const labelled = [
      `${FLOW}/ui.yaml`,
      '    role: textbox\n',
      `    role: textbox\n    ${label}\n`,
    ] as const;

    expect(check(withField(labelled)).delurio.output).toMatch(
      /: error: .* \[catalog-key-missing\]/
    );

    const { delurio } = check(
      withField(labelled, [`${FLOW}/catalog/en.json`, '{\n', `{\n  ${word},\n`])
    );
    expect(delurio.status, delurio.output).toBe(0);
  });
});

describe('the commands of the graph guide', () => {
  /** Every target the guide names: `nx run <project>:<target>`, `nx <target> <project>` and `<project>:<target>`. */
  const named = new Map<string, Set<string>>();
  for (const [, project = '', target = ''] of [
    ...guide.matchAll(/\bnx run ([\w-]+):([\w:-]+)/g),
    ...guide.matchAll(/`([a-z][\w-]*):([a-z][\w-]*)`/g),
    ...[...guide.matchAll(/\bnx (?!run\b)([\w-]+) ([\w-]+)/g)].map(
      ([all, target, project]) => [all, project, target]
    ),
  ]) {
    named.set(project, (named.get(project) ?? new Set()).add(target));
  }
  /** The targets of each project, as `nx show project` lists them. */
  const targets = new Map<string, readonly string[]>();

  // Nx may have to compute the project graph first, as in CI's coverage job.
  beforeAll(() => {
    for (const project of named.keys()) {
      const shown = execFileSync(
        'pnpm',
        ['exec', 'nx', 'show', 'project', project, '--json'],
        {
          cwd: REPO_ROOT,
          encoding: 'utf8',
        }
      );
      targets.set(project, Object.keys(JSON.parse(shown).targets));
    }
  }, 120_000);

  it('finds the commands the guide explains', () => {
    expect([...named.keys()].sort()).toEqual([
      'docs-checks',
      'graphs',
      'ui-checks',
    ]);
    expect([...(named.get('graphs') ?? [])].sort()).toEqual([
      'check',
      'claims',
      'domain-drift',
      'flow-tests',
      'kit-check',
      'replay',
      'verify',
    ]);
    expect([...(named.get('ui-checks') ?? [])].sort()).toEqual([
      'gallery',
      'replay',
    ]);
  });

  it('are targets of the workspace', () => {
    const missing = [...named].flatMap(([project, of]) =>
      [...of]
        .filter((target) => !targets.get(project)?.includes(target))
        .map((target) => `${project}:${target}`)
    );

    expect(missing).toEqual([]);
  });

  it('are all the targets of the project graphs', () => {
    expect([...(named.get('graphs') ?? [])].sort()).toEqual(
      [...(targets.get('graphs') ?? [])].sort()
    );
  });
});

describe('the delurio of the graph guide', () => {
  const { version } = JSON.parse(
    readFileSync(join(DELURIO, 'package.json'), 'utf8')
  ) as {
    version: string;
  };
  const links = [
    ...guide.matchAll(
      /https:\/\/github\.com\/delurio-labs\/delurio\/blob\/([^/\s]+)\/([^\s#)]+)(?:#([^\s)]+))?/g
    ),
  ].map(([, tag = '', file = '', anchor]) => ({ tag, file, anchor }));

  /** The anchors GitHub gives the headings of a page: lower case, without punctuation, `-` for a space. */
  const anchorsOf = (page: string) =>
    [...page.matchAll(/^#+ (.+)$/gm)].map(([, heading = '']) =>
      heading
        .toLowerCase()
        .replace(/[^\p{L}\p{N}\s_-]/gu, '')
        .replaceAll(' ', '-')
    );

  it('is the pinned version', () => {
    expect(guide).toContain(`QAuth pins delurio **${version}**`);
  });

  it('is the one it links to, at pages and headings that release has', () => {
    expect(links.length).toBeGreaterThan(4);
    for (const { tag, file, anchor } of links) {
      expect(tag).toBe(`v${version}`);
      const page = readFileSync(join(DELURIO, file), 'utf8');
      if (anchor !== undefined) expect(anchorsOf(page)).toContain(anchor);
    }
  });
});

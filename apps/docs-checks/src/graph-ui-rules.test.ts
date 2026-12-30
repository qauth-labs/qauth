import { spawnSync } from 'node:child_process';
import {
  cpSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';

import { load } from '@delurio/cli/graph';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The UI rules of ADR-021 §2, tried on its worked example (#561).
 *
 * The example, removing an app's access, is the graph the replay's fixture page implements
 * (`apps/ui-checks/fixtures/replay`, #566), and passes. Each invalid copy is the same graph with one
 * edit that breaks one rule, and must fail with that rule's name. The
 * graphs under `graphs/` are held to the same rules by `graphs:check` (graphs/README.md, "UI rules").
 */

const FIXTURES = join(REPO_ROOT, 'apps/ui-checks/fixtures/replay/graphs');
const FIXTURE = join(FIXTURES, 'revoke-consent');

interface Edit {
  readonly file: 'flow.yaml' | 'ui.yaml';
  readonly from: string;
  readonly to: string;
}

/** The invalid copies: the rule each breaks, and what it does to the example. */
const INVALID: Readonly<
  Record<string, { readonly breaks: string; readonly edits: Edit[] }>
> = {
  'event-unhandled': {
    breaks:
      'the confirm button stays enabled while the removal runs, which handles no CONFIRM',
    edits: [
      {
        file: 'ui.yaml',
        from: '    disabledIn: [pending]\n    emits: CONFIRM\n',
        to: '    emits: CONFIRM\n',
      },
    ],
  },
  'focus-not-shown': {
    breaks:
      'the dialog gives the focus back to a node that no screen it closes into shows',
    edits: [
      { file: 'ui.yaml', from: 'focus:\n  revoked: done\n\n', to: '' },
      {
        file: 'ui.yaml',
        from: '[ask, revoke], whenGone: done',
        to: '[ask, busy]',
      },
    ],
  },
  'returns-focus-not-dialog': {
    breaks: 'a second focus return starts at the page, not at a dialog',
    edits: [
      {
        file: 'ui.yaml',
        from: '  - { returnsFocus: [ask, revoke], whenGone: done }\n',
        to: '  - { returnsFocus: [ask, revoke], whenGone: done }\n  - { returnsFocus: [page, revoke] }\n',
      },
    ],
  },
  'effect-needs-failure': {
    breaks: 'the removal has no way on when it fails',
    edits: [
      {
        file: 'flow.yaml',
        from: '      FAIL.server: { target: asking, effect: [markTried] }\n',
        to: '',
      },
      // The failure notice would wait for a failure that no longer comes, and break node-never-shown too.
      { file: 'ui.yaml', from: '    when: tried\n', to: '' },
    ],
  },
  'accessible-name-missing': {
    breaks: 'the confirm button has neither a text nor a name',
    edits: [
      { file: 'ui.yaml', from: '    text: { key: Revoke.confirm }\n', to: '' },
    ],
  },
  'dialog-labelled': {
    breaks: 'the dialog is labelled by nothing',
    edits: [
      { file: 'ui.yaml', from: '    name: { labelledBy: title }\n', to: '' },
      { file: 'ui.yaml', from: '  - { labelledBy: [ask, title] }\n', to: '' },
    ],
  },
  'focus-return': {
    breaks: 'the dialog does not say where the focus goes when it closes',
    edits: [
      {
        file: 'ui.yaml',
        from: '  - { returnsFocus: [ask, revoke], whenGone: done }\n',
        to: '',
      },
    ],
  },
  'destructive-needs-confirm': {
    breaks: 'Remove access removes it at once, with no confirmation between',
    edits: [
      {
        file: 'flow.yaml',
        from: '      REVOKE: asking\n',
        to: '      REVOKE: pending\n',
      },
      {
        file: 'flow.yaml',
        from: 'main: [REVOKE, CONFIRM, DONE]',
        to: 'main: [REVOKE, DONE]',
      },
    ],
  },
  'node-never-shown': {
    breaks: 'the failure notice waits for what never holds',
    edits: [
      {
        file: 'ui.yaml',
        from: '    when: tried\n',
        to: "    when: 'tried and not tried'\n",
      },
    ],
  },
};

/** Every finding of `delurio check --strict` over the copies: `[copy, level, rule]`. */
let findings: readonly (readonly [string, string, string])[] = [];
let output = '';
let root = '';
let temporary = '';

function writeCopy(name: string, edits: readonly Edit[]): void {
  const folder = join(root, name);
  cpSync(FIXTURE, folder, { recursive: true });
  for (const { file, from, to } of edits) {
    const path = join(folder, file);
    const source = readFileSync(path, 'utf8');
    // An edit that no longer finds its text would leave a valid copy under an invalid name.
    expect(
      source.split(from),
      `${name}: ${file} holds the text it edits once`
    ).toHaveLength(2);
    writeFileSync(
      path,
      source.replace(from, () => to)
    );
  }
}

const rulesOf = (copy: string) =>
  findings
    .filter(([name]) => name === copy)
    .map(([, level, rule]) => `${level} ${rule}`);

beforeAll(() => {
  temporary = mkdtempSync(join(tmpdir(), 'qauth-ui-rules-'));
  // delurio looks for the domain a flow names under the nearest folder called `graphs`.
  root = join(temporary, 'graphs');
  cpSync(join(FIXTURES, 'domain'), join(root, 'domain'), { recursive: true });
  writeCopy('valid', []);
  for (const [rule, { edits }] of Object.entries(INVALID)) {
    writeCopy(rule, edits);
  }
  const cli = join(
    dirname(createRequire(__filename).resolve('@delurio/cli/package.json')),
    'js/cli.js'
  );
  const run = spawnSync(
    process.execPath,
    [cli, 'check', root, '--strict', '--no-app'],
    {
      cwd: root,
      encoding: 'utf8',
    }
  );
  output = `${run.stdout}${run.stderr}`;
  findings = [
    ...output.matchAll(
      /^([^/\s:]+)\/\S+: (error|warning): .* \[([a-z-]+)\]$/gm
    ),
  ].map(([, copy = '', level = '', rule = '']) => [copy, level, rule] as const);
});

afterAll(() => {
  rmSync(temporary, { recursive: true, force: true });
});

describe("delurio's UI rules on the worked example of ADR-021", () => {
  it('reads every copy', () => {
    const copies = 1 + Object.keys(INVALID).length;
    expect(output).toContain(`delurio check: ${copies} graphs, `);
  });

  it('passes the example', () => {
    expect(rulesOf('valid')).toEqual([]);
  });

  it.each(Object.entries(INVALID))('rejects a copy by the rule %s', (rule) => {
    expect(rulesOf(rule)).toEqual([`error ${rule}`]);
  });
});

describe('the graphs under graphs/', () => {
  // delurio holds only a marked action to its confirmation (`destructive-needs-confirm`): it cannot
  // know that an action destroys something. An action drawn as dangerous says that it does, so it
  // carries the mark, or is the answer in the dialog that asks.
  it('mark every action drawn as dangerous, but for the answer in a dialog', () => {
    const dangerous = readdirSync(join(REPO_ROOT, 'graphs/flows'), {
      recursive: true,
      withFileTypes: true,
    })
      .filter((entry) => entry.isFile() && entry.name === 'ui.yaml')
      .flatMap(({ parentPath }) => {
        const nodes = Object.entries(load(parentPath).ui?.nodes ?? {});
        const asking = new Set(
          nodes
            .filter(
              ([, { role }]) => role === 'dialog' || role === 'alertdialog'
            )
            .flatMap(([, dialog]) => dialog.in ?? [])
        );
        return nodes
          .filter(
            ([, { type, tone }]) =>
              type === 'action' && JSON.stringify(tone)?.includes('danger')
          )
          .map(([id, node]) => ({
            node: `${relative(REPO_ROOT, parentPath)}: ${id}`,
            marked: node.intent === 'destructive',
            answers:
              node.intent === 'confirm' &&
              (node.in ?? []).every((at) => asking.has(at)),
          }));
      });
    expect(dangerous.length).toBeGreaterThan(30);
    expect(
      dangerous.filter(({ marked, answers }) => !marked && !answers)
    ).toEqual([]);
  });
});

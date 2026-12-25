import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The UI rules of ADR-021 §2, tried on its worked example (#561).
 *
 * `fixtures/revoke-consent` is the example, removing an app's access, and passes. Each invalid copy
 * is the same graph with one edit that breaks one rule, and must fail with that rule's name. The
 * graphs under `graphs/` are held to the same rules by `graphs:check`.
 *
 * delurio does not enforce every rule yet (delurio-labs/delurio#3). Those copies are listed under
 * `NOT_ENFORCED`, and the test holds that they still pass: the pull request that moves delurio to
 * the release that rejects one sees it fail here, and moves the copy to `ENFORCED` with the rule's
 * id. Until then the rule is a review item (ADR-021 §2, graphs/README.md, "UI rules").
 */

const FIXTURE = join(REPO_ROOT, 'apps/docs-checks/fixtures/revoke-consent');

interface Edit {
  readonly file: 'flow.yaml' | 'ui.yaml';
  readonly from: string;
  readonly to: string;
}

/** The invalid copies delurio rejects: the rule each names, and what it does to the example. */
const ENFORCED: Readonly<Record<string, { readonly breaks: string; readonly edits: Edit[] }>> = {
  'event-unhandled': {
    breaks: 'the confirm button stays enabled while the removal runs, which handles no CONFIRM',
    edits: [
      {
        file: 'ui.yaml',
        from: '    disabledIn: [pending]\n    emits: CONFIRM\n',
        to: '    emits: CONFIRM\n',
      },
    ],
  },
  'focus-not-shown': {
    breaks: 'the dialog gives the focus back to a node that no screen it closes into shows',
    edits: [
      { file: 'ui.yaml', from: 'focus:\n  revoked: done\n\n', to: '' },
      { file: 'ui.yaml', from: '[ask, revoke], whenGone: done', to: '[ask, busy]' },
    ],
  },
  'returns-focus-not-dialog': {
    breaks: 'the focus return starts at the page, not at the dialog',
    edits: [
      {
        file: 'ui.yaml',
        from: 'returnsFocus: [ask, revoke]',
        to: 'returnsFocus: [page, revoke]',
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
    ],
  },
};

/** The invalid copies delurio still passes, by the rule of delurio-labs/delurio#3 each breaks. */
const NOT_ENFORCED: typeof ENFORCED = {
  'accessible-name-missing': {
    breaks: 'the confirm button has neither a text nor a name',
    edits: [{ file: 'ui.yaml', from: '    text: { key: Revoke.confirm }\n', to: '' }],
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
      { file: 'ui.yaml', from: '  - { returnsFocus: [ask, revoke], whenGone: done }\n', to: '' },
    ],
  },
  'destructive-needs-confirm': {
    breaks: 'Remove access removes it at once, with no confirmation between',
    edits: [
      { file: 'flow.yaml', from: '      REVOKE: asking\n', to: '      REVOKE: pending\n' },
      { file: 'flow.yaml', from: 'main: [REVOKE, CONFIRM, DONE]', to: 'main: [REVOKE, DONE]' },
    ],
  },
  'node-never-shown': {
    breaks: 'the failure notice waits for what never holds',
    edits: [
      { file: 'ui.yaml', from: '    when: tried\n', to: "    when: 'tried and not tried'\n" },
    ],
  },
};

/** Every finding of `delurio check --strict` over the copies: `[copy, level, rule]`. */
let findings: readonly (readonly [string, string, string])[] = [];
let output = '';
let root = '';

function writeCopy(name: string, edits: readonly Edit[]): void {
  const folder = join(root, name);
  cpSync(FIXTURE, folder, { recursive: true });
  for (const { file, from, to } of edits) {
    const path = join(folder, file);
    const source = readFileSync(path, 'utf8');
    // An edit that no longer finds its text would leave a valid copy under an invalid name.
    expect(source.split(from), `${name}: ${file} holds the text it edits once`).toHaveLength(2);
    writeFileSync(
      path,
      source.replace(from, () => to)
    );
  }
}

const rulesOf = (copy: string) =>
  findings.filter(([name]) => name === copy).map(([, level, rule]) => `${level} ${rule}`);

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'qauth-ui-rules-'));
  writeCopy('valid', []);
  for (const [rule, { edits }] of Object.entries({ ...ENFORCED, ...NOT_ENFORCED })) {
    writeCopy(rule, edits);
  }
  const cli = join(
    dirname(createRequire(__filename).resolve('@delurio/cli/package.json')),
    'js/cli.js'
  );
  const run = spawnSync(process.execPath, [cli, 'check', root, '--strict', '--no-app'], {
    cwd: root,
    encoding: 'utf8',
  });
  output = `${run.stdout}${run.stderr}`;
  findings = [...output.matchAll(/^([^/\s:]+)\/\S+: (error|warning): .* \[([a-z-]+)\]$/gm)].map(
    ([, copy = '', level = '', rule = '']) => [copy, level, rule] as const
  );
});

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe("delurio's UI rules on the worked example of ADR-021", () => {
  it('reads every copy', () => {
    const copies = 1 + Object.keys(ENFORCED).length + Object.keys(NOT_ENFORCED).length;
    expect(output).toContain(`delurio check: ${copies} graphs, `);
  });

  it('passes the example', () => {
    expect(rulesOf('valid')).toEqual([]);
  });

  it.each(Object.entries(ENFORCED))('rejects a copy by the rule %s', (rule) => {
    expect(rulesOf(rule)).toEqual([`error ${rule}`]);
  });

  it.each(Object.entries(NOT_ENFORCED))(
    'does not enforce %s yet (when this fails, move the copy to ENFORCED)',
    (rule) => {
      expect(rulesOf(rule)).toEqual([]);
    }
  );
});

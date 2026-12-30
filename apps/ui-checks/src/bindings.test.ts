import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  APPS_BINDING,
  baselineOf,
  type BoundFlow,
  boundFlows,
  GRAPHS_FOLDERS,
  matrixOf,
  MAX_RUN_WALKS,
  onlyUnbound,
  openedApps,
  readBinding,
  runsOf,
  shareOf,
  walksOf,
} from './bindings.ts';
import { loadPages, UI_CHECKS_ROOT, WORKSPACE_ROOT } from './registry.ts';

/** The bindings of the UI graphs (#566): what a replay walks, and how it may find an element. */

const flows = GRAPHS_FOLDERS.flatMap(boundFlows);

/**
 * The lines of a binding that find an element by what no person perceives, a test id or a CSS
 * selector (`css`, or the `frame` an element is in; an element id is one), and do not say why in a
 * comment on the line or above it.
 */
function unexplainedLocators(text: string): string[] {
  const lines = text.split('\n').map((line) => {
    // A `#` in a quoted value is a selector's, such as '.card #pay', and starts no comment.
    const plain = line.replace(/"[^"]*"|'[^']*'/g, (quoted, at: number) =>
      /^\s*:/.test(line.slice(at + quoted.length)) ? quoted : "''"
    );
    const [code = '', ...comment] = plain.split(/(?:^|\s)#/);
    return { line, code, explained: comment.join('').trim() !== '' };
  });
  return lines
    .filter(
      ({ code, explained }, at) =>
        /(?:^|[\s{,])["']?(?:testId|css|frame)["']?\s*:/.test(code) &&
        !explained &&
        !(lines[at - 1]?.code.trim() === '' && lines[at - 1]?.explained)
    )
    .map(({ line }) => line);
}

describe("the apps' binding", () => {
  const { binding } = readBinding(APPS_BINDING);

  it('has the address of every app with graphs, as pages.json serves it', () => {
    const served = loadPages()
      .apps.filter(({ project }) => project !== 'ui')
      .map(({ server }) => server.url);
    expect(Object.values(binding.apps).sort()).toEqual(served.sort());
  });

  it("opens each account's own app", () => {
    const accounts = binding['accounts'] as Record<string, { home: string }>;
    const { accountConsole, adminConsole, developerPortal } = binding.apps;
    expect(Object.values(accounts).map(({ home }) => home)).toEqual(
      [accountConsole, adminConsole, developerPortal].map((app) => `${app}/`)
    );
  });
});

describe('the flows a browser replay walks', () => {
  it('include the fixture page, under the shared binding', () => {
    const fixture = flows.find(({ id }) => id === 'fixture.revoke-consent');
    const { binding, files } = readBinding(
      join(fixture?.folder ?? '', 'binding.yaml')
    );
    expect(files.map((file) => relative(WORKSPACE_ROOT, file))).toEqual([
      'apps/ui-checks/fixtures/replay/graphs/revoke-consent/binding.yaml',
      'graphs/bindings/effects.binding.yaml',
      'graphs/bindings/apps.binding.yaml',
    ]);
    expect(Object.keys(binding.apps)).toContain('accountConsole');
    // delurio holds this request while it looks at the state; a stub told to hold it too would never answer.
    expect(binding.states['pending']?.call).toBeDefined();
    expect(binding.events).toEqual({});
    expect(binding.scenarios['person']?.setup).toEqual([]);
  });

  it('open the app each names, which the replay starts', () => {
    const chooser = flows.find(({ id }) => id === 'core.select-account');
    expect(openedApps(join(chooser?.folder ?? '', 'binding.yaml'))).toContain(
      readBinding(APPS_BINDING).binding.apps['ceremonyApp']
    );
    const fixture = flows.find(({ id }) => id === 'fixture.revoke-consent');
    expect(openedApps(join(fixture?.folder ?? '', 'binding.yaml'))).toEqual([
      'http://127.0.0.1:4471',
    ]);
  });

  it('find no element by a test id, a CSS class or an element id without saying why', () => {
    const files = new Set(
      flows.flatMap(
        ({ folder }) => readBinding(join(folder, 'binding.yaml')).files
      )
    );
    expect(files.size).toBeGreaterThan(1);
    for (const file of files) {
      const found = unexplainedLocators(readFileSync(file, 'utf8'));
      expect(found, relative(WORKSPACE_ROOT, file)).toEqual([]);
    }
  });

  it('are captured in light and dark, at 360 and 1280 pixels', () => {
    for (const { id, folder } of flows) {
      const { gallery } = readBinding(join(folder, 'binding.yaml')).binding;
      expect(gallery, id).toMatchObject({
        themes: ['light', 'dark'],
        widths: [360, 1280],
        threshold: 0,
      });
    }
  });

  it('are held to baselines of their own, or to none', () => {
    const held = flows.filter((flow) => baselineOf(flow) !== undefined);
    expect(held.map(({ id }) => id)).toContain('fixture.revoke-consent');
    for (const flow of held)
      expect(baselineOf(flow)).toBe(
        join(UI_CHECKS_ROOT, 'baselines/graph-states', flow.id)
      );
    // Where delurio puts the pictures of a binding that names no folder: nothing here would compare them.
    for (const { id, folder } of flows)
      expect(existsSync(join(folder, 'gallery')), id).toBe(false);
  });

  it('have their gallery taken by CI where they are held to baselines', () => {
    const ci = readFileSync(
      join(WORKSPACE_ROOT, '.github/workflows/ci.yml'),
      'utf8'
    );
    const [, named = ''] =
      /^ +run: pnpm exec nx run ui-checks:gallery .*-- (.+)$/m.exec(ci) ?? [];
    const held = flows.filter((flow) => baselineOf(flow) !== undefined);

    expect(named.split(' ')).toEqual(
      expect.arrayContaining(held.map(({ id }) => id))
    );
    expect(flows.map(({ id }) => id)).toEqual(
      expect.arrayContaining(named.split(' '))
    );
  });

  it('have one baseline of each state, theme and width they are held to, and no other', () => {
    // A missing one is made by `ui-checks:update-snapshots` (README.md, "Updating the baselines").
    for (const flow of flows) {
      const folder = baselineOf(flow);
      if (folder === undefined) continue;
      const { states, themes, widths } = matrixOf(flow);
      const onDisk = existsSync(folder)
        ? readdirSync(folder, { recursive: true, withFileTypes: true })
            .filter((entry) => entry.isFile())
            .map(({ parentPath, name }) =>
              relative(folder, join(parentPath, name))
            )
        : [];
      expect(onDisk.sort(), flow.id).toEqual(
        states
          .flatMap((state) =>
            themes.flatMap((theme) =>
              widths.map((width) => `${state}/${theme}-${width}.png`)
            )
          )
          .sort()
      );
    }
  });

  it.each([
    ['nodes: { pay: { testId: pay } }', 1],
    ['    css: "#pay"', 1],
    ['    "css": .pay', 1],
    ["    css: '.card #pay'", 1],
    ["    frame: '#pay iframe'", 1],
    ["    pay: { name: 'No #1', css: .pay }", 1],
    ["    css: '.card #pay' # the provider's own", 0],
    ['    css: iframe .pay # the provider draws it, and names it nothing', 0],
    ['# the provider draws it, and names it nothing\n    css: .pay', 0],
    ['    role: button\n    name: Pay', 0],
  ])('are held to that by a locator such as %j', (text, count) => {
    expect(unexplainedLocators(text)).toHaveLength(count);
  });
});

describe('onlyUnbound', () => {
  it.each([
    [['pass', 'not bound'], true],
    [['pass'], true],
    [['not bound'], false],
    [[], false],
    [['pass', 'mismatch'], false],
    [['pass', 'not bound', 'not found'], false],
    [['pass', 'error'], false],
  ])('is, of walks that ended %j, %s', (statuses, expected) => {
    const walks = statuses.map((status) => ({ status }));
    expect(
      onlyUnbound(JSON.stringify({ schema: 'delurio-replay/0', walks }))
    ).toBe(expected);
  });
});

describe('runsOf', () => {
  const flow = (id: string) => ({ id, folder: id });
  const split = (walks: Record<string, number>) =>
    runsOf(Object.keys(walks).map(flow), ({ id }) => walks[id] ?? 0).map(
      (run) => run.map(({ id }) => id)
    );

  it('fills a run to the last walk, and starts another for the next flow', () => {
    expect(split({ a: MAX_RUN_WALKS - 50, b: 50, c: 1 })).toEqual([
      ['a', 'b'],
      ['c'],
    ]);
    expect(split({ a: MAX_RUN_WALKS - 50, b: 51 })).toEqual([['a'], ['b']]);
    expect(split({})).toEqual([]);
  });

  it('refuses a flow that no run walks whole', () => {
    expect(() => split({ a: MAX_RUN_WALKS + 1 })).toThrow(
      `a has ${MAX_RUN_WALKS + 1} walks, and a run makes at most ${MAX_RUN_WALKS}`
    );
  });

  it('puts every flow of the repository in a run that walks it whole', () => {
    for (const graphs of GRAPHS_FOLDERS) {
      const bound = boundFlows(graphs);
      const runs = runsOf(bound);
      expect(runs.flat()).toEqual(bound);
      for (const run of runs) {
        const sum = (of: (each: BoundFlow) => number) =>
          run.reduce((total, each) => total + of(each), 0);
        expect(sum(shareOf)).toBeLessThanOrEqual(MAX_RUN_WALKS);
        expect(sum(walksOf)).toBeLessThanOrEqual(200);
      }
    }
  });
});

describe('boundFlows', () => {
  let root = '';
  const write = (folder: string, files: Record<string, string>) => {
    mkdirSync(join(root, folder), { recursive: true });
    for (const [name, text] of Object.entries(files))
      writeFileSync(join(root, folder, name), text);
  };

  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), 'qauth-bindings-'));
    const extending = (parent: string, flow: string) =>
      `kind: binding\nflow: ${flow}\nextends: ${parent}\n`;
    write('account/page', {
      'ui.yaml': '',
      'binding.yaml': extending('../../account.yaml', 'account.page'),
    });
    write('.', { 'account.yaml': `kind: binding\nextends: ${APPS_BINDING}\n` });
    write('core/endpoint', {
      'binding.yaml': extending(APPS_BINDING, 'core.endpoint'),
    });
    write('core/error-page', {
      'ui.yaml': '',
      'binding.yaml': extending('../server.yaml', 'core.error-page'),
    });
    write('core/unbound', { 'ui.yaml': '' });
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it('takes a flow with screens whose binding comes to the apps, and no other', () => {
    expect(boundFlows(root)).toEqual([
      { id: 'account.page', folder: join(root, 'account/page') },
    ]);
  });
});

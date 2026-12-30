import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

import {
  catalogWords,
  focusAfter,
  type Graph,
  load,
  shownIn,
  type UiNode,
} from '@delurio/cli/graph';
import { cover, type CoverPath, Model } from '@delurio/cli/model';
import {
  expect,
  type Locator,
  type Page,
  type Route,
  test,
} from '@playwright/test';

import { readDomain } from '../effect-stub/operations.ts';
import { type EffectStub, startEffectStub } from '../effect-stub/server.ts';
import {
  COPIES,
  type CopyName,
  GALLERY_COPIES,
  type GalleryCopyName,
  startFixture,
} from '../fixtures/replay/server.ts';
import { runAxe } from '../src/axe.ts';
import { readBinding } from '../src/bindings.ts';
import { COLOR_SCHEMES } from '../src/page.ts';
import { UI_CHECKS_ROOT } from '../src/registry.ts';

/**
 * outside replay: delurio's engine runs at delur.io, for a project there, and takes no pull request
 * from a fork (ADR-021 §3, amendment of 2026-12-28). `ui-checks:replay` runs that engine, in CI's
 * `ui-checks-replay` job. This walk needs no account, so every pull request has it.
 *
 * The fixture page (fixtures/replay/page.html) walked through its binding, and three broken copies
 * that must fail; and the three copies the state gallery is for (#567), which hold what the gallery must
 * find and nothing else. delurio says what to walk (`cover`), what each state shows and where the focus
 * goes, all from its published module; this file presses the buttons, holds the request the binding
 * names until the screen that waits for it is checked, as delurio does, and compares. The effect stub
 * answers it. It reads of a graph and a binding only what this fixture uses.
 */
const FLOW = join(UI_CHECKS_ROOT, 'fixtures/replay/graphs/revoke-consent');
const DOMAIN = join(UI_CHECKS_ROOT, 'fixtures/replay/graphs/domain');
const graph = load(FLOW);
const model = new Model(graph.flow);
const { binding } = readBinding(join(FLOW, 'binding.yaml'));
const PATHS = cover(model, 'all').paths;
const COMPARE = { timeout: 3_000 };

/** The binding's strings: `{fixture}` and `{stub.examples.<entity>.<field>}`. */
function filled(
  text: string,
  values: Readonly<Record<string, unknown>>
): string {
  return text.replace(/\{([^}]+)\}/g, (_, path: string) => {
    const value = path
      .split('.')
      .reduce<unknown>(
        (at, key) => (at as Record<string, unknown> | undefined)?.[key],
        values
      );
    if (typeof value !== 'string') throw new Error(`nothing gives {${path}}`);
    return value;
  });
}

/** Takes the event that ends the state: the request goes on to the page's server, or fails as the binding says. */
type EndCall = (event: string) => Promise<void>;

/** Holds the request the state waits for (its `call`), from before it is made; undefined for a state that names none. */
async function holdCall(
  page: Page,
  state: string
): Promise<EndCall | undefined> {
  const { call, fail } = binding.states[state] ?? {};
  if (call === undefined) return undefined;
  if (typeof call === 'string')
    throw new Error(`${state}: a call has a method`);
  let hold: (route: Route) => void = () => undefined;
  const held = new Promise<Route>((resolve) => {
    hold = resolve;
  });
  await page.route(call.url, (route) => hold(route), { times: 1 });
  return async (event) => {
    const route = await held;
    expect(route.request().method(), `${state}: its call`).toBe(call.method);
    if (event === 'DONE') return route.continue();
    const failure = fail?.[event];
    if (typeof failure !== 'object' || failure.status === undefined)
      throw new Error(`${state}: the binding gives no status for ${event}`);
    return route.fulfill({ status: failure.status });
  };
}

/** The words of a node: its text, with the values ui.yaml's samples give. */
function wordsOf(g: Graph, node: UiNode | undefined): string {
  const values = Object.fromEntries(
    Object.entries(node?.text?.params ?? {}).map(([name, sample]) => [
      name,
      String(g.ui.samples[sample]),
    ])
  );
  return String(catalogWords(g, node?.text?.key ?? '', values));
}

/** What a person can reach: all of the page, or the modal dialog alone while one is open, as the rest is then inert. */
const REACHABLE = 'html:not(:has(:modal)) *, :modal, :modal *';

/** A node on the page, by its role and its accessible name, or by its words where no words name the role. */
function find(
  page: Page,
  id: string
): { locator: Locator; what: string } | null {
  const node = graph.ui.nodes[id];
  if (node?.role === undefined) return null;
  const role = node.role as Parameters<Page['getByRole']>[0];
  const reachable = page.locator(REACHABLE);
  const label = node.name?.labelledBy;
  if (
    label !== undefined ||
    node.type === 'action' ||
    node.role === 'heading'
  ) {
    const name = wordsOf(
      graph,
      label === undefined ? node : graph.ui.nodes[label]
    );
    return {
      locator: page.getByRole(role, { name, exact: true }).and(reachable),
      what: `${role} "${name}"`,
    };
  }
  const words = wordsOf(graph, node);
  const locator = page
    .getByRole(role)
    .filter({ hasText: words })
    .and(reachable);
  return { locator, what: `${role} that says "${words}"` };
}

interface Situation {
  readonly state: string;
  readonly context: ReturnType<Model['initials']>[number];
  /** The events that led here, the last one first. */
  readonly after: readonly string[];
}

const drawn = (id: string, { state, context }: Situation) => {
  const node = graph.ui.nodes[id];
  return (
    node !== undefined &&
    shownIn(node, state) &&
    (node.when === undefined || model.test(node.when, state, context))
  );
};

/**
 * Holds the page to the graph's screen of a situation. A failure names the state, the events that
 * led there, the node and what was expected of it.
 */
async function checkScreen(
  page: Page,
  at: Situation,
  focused: string | undefined,
  text?: string
) {
  const where = [at.state, ...at.after].join(' < ');
  for (const [id, node] of Object.entries(graph.ui.nodes)) {
    const found = find(page, id);
    if (found === null) continue;
    const { locator, what } = found;
    const shown = drawn(id, at);
    const expected = `${where}: ${id}: expected ${shown ? '' : 'no '}${what}`;
    await expect(locator, expected).toHaveCount(shown ? 1 : 0, COMPARE);
    if (!shown || node.type !== 'action') continue;
    const disabled = node.disabledIn?.includes(at.state) ?? false;
    await expect(
      locator,
      `${expected}, ${disabled ? 'disabled' : 'enabled'}`
    ).toBeEnabled({
      ...COMPARE,
      enabled: !disabled,
    });
  }
  if (text !== undefined) {
    await expect(
      page.getByText(text),
      `${where}: expected "${text}"`
    ).toBeVisible(COMPARE);
  }
  const focus = focused === undefined ? null : find(page, focused);
  if (focus !== null) {
    const expected = `${where}: ${focused}: expected the focus on ${focus.what}`;
    await expect(focus.locator, expected).toBeFocused(COMPARE);
  }
}

/** Called on each screen of a walk, once it is the graph's. */
type OnScreen = (at: Situation) => Promise<void>;

async function walk(
  page: Page,
  path: CoverPath,
  stub: EffectStub,
  origin: string,
  onScreen?: OnScreen
): Promise<void> {
  const values = {
    ...binding.apps,
    fixture: origin,
    stub: { examples: stub.examples },
  };
  const scenario = binding.scenarios['person'];
  const textOf = (state: string) => {
    const text = binding.states[state]?.text;
    return text === undefined ? undefined : filled(text, values);
  };
  const [context = []] = model.initials(path.start);
  let at: Situation = { state: graph.flow.initial, context, after: [] };

  await page.goto(filled(scenario?.open ?? '', values));
  await checkScreen(
    page,
    at,
    focusAfter(graph.ui, null, at.state)?.node,
    textOf(at.state)
  );
  await onScreen?.(at);

  let endCall: EndCall | undefined;
  for (const event of path.events) {
    const from = at;
    const step = model
      .steps(from.state, from.context)
      .find((next) => next.event === event);
    if (step === undefined)
      throw new Error(`${from.state} does not take ${event}`);
    const pressed = Object.keys(graph.ui.nodes).find(
      (id) => graph.ui.nodes[id]?.emits === event && drawn(id, from)
    );
    const endThis = endCall;
    endCall = await holdCall(page, step.target);
    if (pressed !== undefined)
      await find(page, pressed)?.locator.click(COMPARE);
    else if (endThis !== undefined) await endThis(event);
    else throw new Error(`nothing makes ${event} happen in ${from.state}`);

    at = {
      state: step.target,
      context: step.ctx,
      after: [event, ...from.after],
    };
    const gone = Object.keys(graph.ui.nodes).filter((id) => !drawn(id, at));
    const focus = focusAfter(graph.ui, from.state, at.state, pressed, gone);
    await checkScreen(page, at, focus?.node, textOf(at.state));
    await onScreen?.(at);
  }
}

/** Walks every path on the page or on a copy of it, each on a page of its own. */
async function replay(
  page: Page,
  copy?: CopyName | GalleryCopyName,
  onScreen?: OnScreen
): Promise<void> {
  const stub = await startEffectStub({
    domains: [readDomain(DOMAIN)],
    port: 0,
  });
  const fixture = await startFixture({ api: stub.origin, port: 0, copy });
  try {
    for (const path of PATHS)
      await walk(page, path, stub, fixture.origin, onScreen);
  } finally {
    await Promise.all([fixture.close(), stub.close()]);
  }
}

test('fixture.revoke-consent: the page passes, and the walks reach every state and transition', async ({
  page,
}, testInfo) => {
  await replay(page);

  // `graphs:flow-tests` runs this test for its report: it goes back from the dialog, which no walk of the engine does.
  const flowReports = process.env['QAUTH_FLOW_REPORTS'];
  const report = flowReports
    ? join(flowReports, 'replay-fixture/coverage.json')
    : join(testInfo.project.outputDir, '../replay/coverage.json');
  const reached = (of: 'states' | 'transitions') => [
    ...new Set(PATHS.flatMap((path) => path[of])),
  ];
  mkdirSync(dirname(report), { recursive: true });
  writeFileSync(
    report,
    JSON.stringify({
      schema: 'delurio-coverage/0',
      flows: {
        [graph.flow.id]: {
          states: reached('states'),
          transitions: reached('transitions'),
        },
      },
    })
  );
  expect(reached('states').sort()).toEqual(
    Object.keys(graph.flow.states).sort()
  );
  const cli = createRequire(import.meta.url).resolve(
    '@delurio/cli/package.json'
  );
  const coverage = spawnSync(
    process.execPath,
    [join(dirname(cli), 'js/cli.js'), 'coverage', FLOW, '--report', report],
    { encoding: 'utf8' }
  );
  expect(coverage.stdout + coverage.stderr).toContain('4 of 4 states');
  expect(coverage.status).toBe(0);
});

/** What the walk says of each broken copy: the state and the way there, the node, and what the graph expects of it. */
const FAILURES: Readonly<Record<CopyName, string>> = {
  unlabelled:
    'asking < REVOKE: ask: expected alertdialog "Remove Example Notes\'s access?"',
  'focus-lost':
    'idle < CANCEL < REVOKE: revoke: expected the focus on button "Remove access"',
  'wrong-name': 'asking < REVOKE: confirm: expected button "Remove"',
};

for (const [copy, failure] of Object.entries(FAILURES) as [
  CopyName,
  string,
][]) {
  test(`fixture.revoke-consent: a copy fails where ${COPIES[copy].breaks}`, async ({
    page,
  }) => {
    const error = await replay(page, copy).then(
      () => new Error('the copy passed, and it should have failed'),
      (reason: Error) => reason
    );
    expect(error.message).toContain(failure);
  });
}

/** The state gallery's matrix (graphs/bindings/apps.binding.yaml). */
const WIDTHS = [360, 1280];

/** What the gallery would have of the page: each state's picture and axe findings, by theme and width. */
async function screens(page: Page, copy?: GalleryCopyName) {
  const pictures = new Map<string, string>();
  const findings = new Set<string>();
  const size = page.viewportSize() ?? { width: 1280, height: 800 };
  await replay(page, copy, async ({ state }) => {
    if (pictures.has(`${state} light-360`)) return;
    for (const colorScheme of COLOR_SCHEMES) {
      await page.emulateMedia({ colorScheme });
      for (const width of WIDTHS) {
        await page.setViewportSize({ width, height: size.height });
        const picture = await page.screenshot({
          fullPage: true,
          animations: 'disabled',
          caret: 'hide',
        });
        pictures.set(
          `${state} ${colorScheme}-${width}`,
          picture.toString('base64')
        );
        const { violations } = await runAxe(page);
        for (const { id } of violations)
          findings.add(`${state} ${colorScheme}: ${id}`);
      }
    }
    await page.emulateMedia({ colorScheme: null });
    await page.setViewportSize(size);
  });
  return { pictures, findings: [...findings] };
}

const shotsOf = (states: readonly string[]) =>
  states.flatMap((state) =>
    COLOR_SCHEMES.flatMap((theme) =>
      WIDTHS.map((width) => `${state} ${theme}-${width}`)
    )
  );

test('fixture.revoke-consent: every state has a picture of its own in each theme and width, and no finding', async ({
  page,
}) => {
  const { pictures, findings } = await screens(page);
  expect([...pictures.keys()].sort()).toEqual(
    shotsOf(Object.keys(graph.flow.states)).sort()
  );
  expect(new Set(pictures.values()).size).toBe(pictures.size);
  expect(findings).toEqual([]);
});

test(`fixture.revoke-consent: a copy where ${GALLERY_COPIES['other-danger'].breaks} looks other there alone`, async ({
  page,
}) => {
  // Two walks of every path, and each state captured and scanned eight times.
  test.slow();
  const good = await screens(page);
  const copy = await screens(page, 'other-danger');
  const changed = [...good.pictures.keys()].filter(
    (shot) => copy.pictures.get(shot) !== good.pictures.get(shot)
  );
  expect(changed.sort()).toEqual(shotsOf(['idle', 'asking', 'pending']).sort());
  expect(copy.findings).toEqual([]);
});

test(`fixture.revoke-consent: a copy where ${GALLERY_COPIES['low-contrast'].breaks} has the finding there alone`, async ({
  page,
}) => {
  const { findings } = await screens(page, 'low-contrast');
  expect(findings).toEqual(
    COLOR_SCHEMES.map((theme) => `revoked ${theme}: color-contrast`)
  );
});

test(`fixture.revoke-consent: a copy where ${GALLERY_COPIES['no-done'].breaks} does not reach it`, async ({
  page,
}) => {
  await expect(replay(page, 'no-done')).rejects.toThrow('revoked < DONE');
});

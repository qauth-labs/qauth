import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';

import { describe, expect, it } from 'vitest';

import {
  budgetOf,
  budgetProblems,
  ceremonyPlan,
  compressible,
  csrfFieldOf,
  type Flow,
  flowProblems,
  formActionsOf,
  formStartsOf,
  INTERACTION_CONTRACT_FILE,
  loadBudgets,
  loadFlows,
  loadFormContract,
  overBudget,
  parseBudgets,
  parseFlow,
  transferBytesOf,
} from './ceremony.js';
import {
  loadPages,
  parsePages,
  targetsOf,
  UI_CHECKS_ROOT,
} from './registry.js';

const app = (overrides: Record<string, unknown> = {}) => ({
  project: 'ceremony',
  description: 'A ceremony app.',
  ceremony: true,
  server: { command: 'serve', cwd: 'apps/x', url: 'http://127.0.0.1:4430' },
  pages: [
    {
      id: 'start',
      path: '/ui/start',
      states: [{ name: 'german', path: '/ui/start', locale: 'de' }],
    },
    {
      id: 'passkey',
      path: '/ui/passkey',
      requiresJs: true,
      requiresJsFor: 'passkey',
    },
  ],
  ...overrides,
});
// JSON leaves out a member set to undefined: `app({ ceremony: undefined })` is an app without it.
const pagesOf = (...apps: unknown[]) => parsePages(JSON.stringify({ apps }));
const firstApp = (registered: unknown) => {
  const [first] = pagesOf(registered).apps;
  if (!first) throw new Error('no app');
  return first;
};
const budget = { transferBytes: 1000, scriptBytes: 100, requests: 3 };
const flow = (overrides: Partial<Flow> = {}): Flow => ({
  name: 'start',
  page: 'ceremony/start',
  description: 'The start page.',
  steps: [{ goto: '/ui/start' }, { expect: { heading: 'Sign in' } }],
  ...overrides,
});

describe('requiresJs in pages.json', () => {
  it('is allowed on a ceremony page, for a passkey, the wallet or a bot challenge only', () => {
    const passkey = targetsOf(firstApp(app())).find(
      (target) => target.page === 'passkey'
    );
    expect(passkey).toMatchObject({
      id: 'ceremony/passkey',
      ceremony: true,
      requiresJsFor: 'passkey',
    });
    const challenge = {
      id: 'challenge',
      path: '/ui/challenge',
      requiresJs: true,
    };
    expect(() =>
      pagesOf(
        app({ pages: [{ ...challenge, requiresJsFor: 'bot-challenge' }] })
      )
    ).not.toThrow();
    const page = { id: 'password', path: '/ui/password', requiresJs: true };
    expect(() =>
      pagesOf(app({ pages: [{ ...page, requiresJsFor: 'password' }] }))
    ).toThrow(/requiresJsFor/);
    expect(() => pagesOf(app({ pages: [page] }))).toThrow(/go together/);
    expect(() =>
      pagesOf(
        app({ pages: [{ id: 'p', path: '/p', requiresJsFor: 'wallet' }] })
      )
    ).toThrow(/go together/);
  });

  it('is refused on a page of an app with no ceremony pages', () => {
    const console = app({ ceremony: undefined });
    expect(() => pagesOf(console)).toThrow(
      /marks passkey requiresJs, but ceremony has no ceremony pages/
    );
  });

  it('leaves the pages of other apps outside the ceremony checks', () => {
    const gallery = app({
      ceremony: undefined,
      pages: [{ id: 'index', path: '/' }],
    });
    const [target] = targetsOf(firstApp(gallery));
    expect(target).toMatchObject({ ceremony: false });
    expect(target).not.toHaveProperty('requiresJsFor');
  });
});

describe('what runs where', () => {
  it('skips the no-JavaScript check of a page that needs JavaScript, and still measures it', () => {
    const pages = pagesOf(app());
    const plan = ceremonyPlan(pages.apps, [
      flow(),
      flow({ name: 'other', page: 'other/start' }),
    ]);
    expect(plan.noJs.map((target) => target.id)).toEqual([
      'ceremony/start',
      'ceremony/start/german',
    ]);
    expect(plan.skipped.map((target) => target.id)).toEqual([
      'ceremony/passkey',
    ]);
    expect(plan.size.map((target) => target.id)).toEqual([
      'ceremony/start',
      'ceremony/start/german',
      'ceremony/passkey',
    ]);
    expect(plan.flows.map((candidate) => candidate.name)).toEqual(['start']);
  });

  it('checks nothing on an app with no ceremony pages', () => {
    const gallery = app({
      ceremony: undefined,
      pages: [{ id: 'index', path: '/' }],
    });
    const plan = ceremonyPlan(pagesOf(gallery).apps, []);
    expect([...plan.noJs, ...plan.skipped, ...plan.size]).toEqual([]);
  });
});

describe('size-budget.json', () => {
  it('parses, gives every ceremony page a budget and budgets nothing else', () => {
    const budgets = loadBudgets();
    const pages = loadPages();
    expect(budgetProblems(budgets, pages)).toEqual([]);
    for (const target of pages.apps
      .filter((app) => app.ceremony)
      .flatMap(targetsOf)) {
      expect(budgetOf(budgets, target), target.id).toBeDefined();
    }
  });

  it('names a ceremony page without a budget, and a budget for no ceremony page', () => {
    const pages = pagesOf(app());
    expect(
      budgetProblems(
        {
          'ceremony/start': budget,
          'ceremony/gone': budget,
          'ceremony/start/gone': budget,
        },
        pages
      )
    ).toEqual([
      'the ceremony page ceremony/passkey has no budget in size-budget.json',
      'size-budget.json budgets ceremony/gone, which is not a registered ceremony page or state',
      'size-budget.json budgets ceremony/start/gone, which is not a registered ceremony page or state',
    ]);
  });

  it("applies a page budget to each of its states, save a state's own", () => {
    const [start, german] = targetsOf(firstApp(app()));
    const own = { ...budget, transferBytes: 2000 };
    expect(start && german).toBeTruthy();
    if (!start || !german) return;
    expect(budgetOf({ 'ceremony/start': budget }, german)).toBe(budget);
    expect(
      budgetOf(
        { 'ceremony/start': budget, 'ceremony/start/german': own },
        german
      )
    ).toBe(own);
    expect(
      budgetOf(
        { 'ceremony/start': budget, 'ceremony/start/german': own },
        start
      )
    ).toBe(budget);
    // A state's budget does not stand for its page.
    expect(
      budgetProblems(
        { 'ceremony/start/german': own, 'ceremony/passkey': budget },
        pagesOf(app())
      )
    ).toEqual([
      'the ceremony page ceremony/start has no budget in size-budget.json',
    ]);
  });

  it('refuses a budget that is not whole bytes, or a key that names no page or state', () => {
    const file = (pages: unknown) => JSON.stringify({ pages });
    expect(() =>
      parseBudgets(file({ 'a/b': { ...budget, transferBytes: 1.5 } }))
    ).toThrow();
    expect(() =>
      parseBudgets(file({ 'a/b': { ...budget, requests: 0 } }))
    ).toThrow();
    expect(() =>
      parseBudgets(file({ 'a/b': { ...budget, scriptBytes: 2000 } }))
    ).toThrow(/scriptBytes/);
    expect(parseBudgets(file({ 'a/b/state': budget }))).toEqual({
      'a/b/state': budget,
    });
    expect(() => parseBudgets(file({ 'a/b/c/d': budget }))).toThrow(
      /Invalid key/
    );
    expect(() => parseBudgets(file({ a: budget }))).toThrow(/Invalid key/);
    expect(() =>
      parseBudgets(file({ 'a/b': { ...budget, note: 'x' } }))
    ).toThrow();
  });

  it('fails each number over its budget with the page, the size and the budget', () => {
    expect(
      overBudget(
        'ceremony/start',
        { transferBytes: 1000, scriptBytes: 100, requests: 3 },
        budget
      )
    ).toEqual([]);
    expect(
      overBudget(
        'ceremony/start',
        { transferBytes: 61_234, scriptBytes: 1500, requests: 7 },
        budget
      )
    ).toEqual([
      'ceremony/start transfers 61,234 bytes, over its budget of 1,000 bytes in size-budget.json',
      'ceremony/start transfers 1,500 bytes of script, over its budget of 100 bytes in size-budget.json',
      'ceremony/start makes 7 requests, over its budget of 3 in size-budget.json',
    ]);
  });
});

describe('the bytes of a response', () => {
  const text = Buffer.from('<p>ceremony</p>'.repeat(200));

  it('are gzip at level 9 for text, script, JSON and SVG', () => {
    for (const type of [
      'text/html; charset=utf-8',
      'text/css',
      'text/javascript',
      'application/javascript',
      'application/json',
      'application/problem+json',
      'image/svg+xml',
    ]) {
      expect(compressible(type), type).toBe(true);
    }
    expect(transferBytesOf(text, 'text/html')).toBe(
      gzipSync(text, { level: 9 }).length
    );
  });

  it('are the body as it is for a font, an image, or when gzip would not shrink it', () => {
    for (const type of [
      'font/woff2',
      'image/png',
      'application/octet-stream',
      undefined,
    ]) {
      expect(compressible(type), String(type)).toBe(false);
      expect(transferBytesOf(text, type)).toBe(text.length);
    }
    expect(transferBytesOf(Buffer.from('a'), 'text/plain')).toBe(1);
    expect(transferBytesOf(Buffer.alloc(0), 'text/html')).toBe(0);
  });
});

describe('flows', () => {
  it('in flows/ parse and fit the registered pages', () => {
    const flows = loadFlows();
    expect(flows.length).toBeGreaterThan(0);
    expect(flowProblems(flows, loadPages())).toEqual([]);
  });

  it('describe goto, fill, submit and expect steps, and start with goto', () => {
    const text = (steps: unknown) =>
      JSON.stringify({ page: 'a/b', description: 'A flow.', steps });
    expect(
      parseFlow(
        text([
          { goto: '/ui/x' },
          { fill: { label: 'Password', value: 'secret' } },
          { submit: 'Sign in' },
          { expect: { url: '/ui/done', heading: 'Done', text: 'Signed in' } },
        ]),
        'x'
      ).steps
    ).toHaveLength(4);
    expect(() => parseFlow(text([{ submit: 'Sign in' }]), 'x')).toThrow(
      /must start with goto/
    );
    expect(() =>
      parseFlow(text([{ goto: '/x' }, { expect: {} }]), 'x')
    ).toThrow(/expects nothing/);
    expect(() => parseFlow(text([{ goto: '//evil.test/' }]), 'x')).toThrow();
    expect(() =>
      parseFlow(text([{ goto: '/x', fill: { label: 'a', value: 'b' } }]), 'x')
    ).toThrow();
    expect(() => parseFlow(text([{ click: 'Sign in' }]), 'x')).toThrow();
  });

  it('are refused for a page that is unregistered, not a ceremony page or needs JavaScript', () => {
    const gallery = app({
      ceremony: undefined,
      project: 'gallery',
      server: { command: 'x', cwd: 'a', url: 'http://127.0.0.1:4410' },
      pages: [{ id: 'index', path: '/' }],
    });
    const pages = pagesOf(app(), gallery);
    expect(flowProblems([flow()], pages)).toEqual([]);
    expect(
      flowProblems(
        [
          flow({ name: 'gone', page: 'ceremony/gone' }),
          flow({
            name: 'gallery',
            page: 'gallery/index',
            steps: [{ goto: '/' }],
          }),
          flow({
            name: 'passkey',
            page: 'ceremony/passkey',
            steps: [{ goto: '/ui/passkey' }],
          }),
        ],
        pages
      )
    ).toEqual([
      'flows/gone.json is for ceremony/gone, which pages.json does not list',
      'flows/gallery.json is for gallery/index, which is not a ceremony page',
      'flows/passkey.json is for ceremony/passkey, which needs JavaScript (requiresJs): it gets no flow',
    ]);
  });

  it('start at their page and open only registered pages', () => {
    const pages = pagesOf(app());
    expect(
      flowProblems(
        [
          flow({ steps: [{ goto: '/ui/passkey' }] }),
          flow({
            name: 'wander',
            steps: [{ goto: '/ui/start' }, { goto: '/ui/elsewhere' }],
          }),
        ],
        pages
      )
    ).toEqual([
      'flows/start.json starts at /ui/passkey, not at a path of ceremony/start',
      'flows/wander.json opens /ui/elsewhere, which pages.json does not register',
    ]);
  });
});

describe('the CSRF member', () => {
  it('is the name the Interaction API contract gives the CSRF value of a step', () => {
    expect(loadFormContract().csrf).toEqual({
      name: 'csrf',
      pattern: '^[A-Za-z0-9_-]{43}$',
    });
  });

  it('is one every answer of the contract carries', () => {
    const contract = JSON.parse(
      readFileSync(INTERACTION_CONTRACT_FILE, 'utf8')
    ) as {
      components: {
        schemas: Record<
          string,
          { oneOf?: { $ref: string }[]; required?: string[] }
        >;
      };
    };
    const { name } = csrfFieldOf(contract);
    const answers = contract.components.schemas['AnswerRequest']?.oneOf ?? [];
    expect(answers.length).toBeGreaterThan(0);
    for (const { $ref } of answers) {
      const schema =
        contract.components.schemas[$ref.replace('#/components/schemas/', '')];
      expect(schema?.required, $ref).toContain(name);
    }
  });

  it('is read from the one contract version there is', () => {
    // A new version (v1-rc.1) moves INTERACTION_CONTRACT_FILE.
    expect(readdirSync(dirname(dirname(INTERACTION_CONTRACT_FILE)))).toEqual([
      'v1-rc.0',
    ]);
  });

  it('is refused unless the contract names exactly one', () => {
    expect(() => csrfFieldOf({})).toThrow(/does not name one CSRF member/);
    const ref = { $ref: '#/components/schemas/Csrf' };
    const contract = (properties: object) => ({
      components: {
        schemas: { Csrf: { pattern: '^x$' }, Interaction: { properties } },
      },
    });
    expect(csrfFieldOf(contract({ token: ref, step: {} }))).toEqual({
      name: 'token',
      pattern: '^x$',
    });
    expect(() => csrfFieldOf(contract({ a: ref, b: ref }))).toThrow();
  });
});

describe('the starts a form may post to (#622)', () => {
  it('are the admin enrolment’s, as its published step document names it', () => {
    expect(loadFormContract().starts).toEqual([
      {
        step: 'admin_enrolment',
        path: '/auth/admin-enrolment',
        member: 'token',
      },
    ]);
  });

  it('throw when a step document no longer names its start', () => {
    expect(() => formStartsOf({})).toThrow(
      /admin_enrolment step does not name its start/
    );
    expect(() =>
      formStartsOf({
        admin_enrolment: {
          description:
            'posts it as a form with the one member `token` to `POST /auth/other`',
        },
      })
    ).toThrow(/does not name its start/);
    expect(
      formStartsOf({
        admin_enrolment: {
          description:
            'posts it with the one member `token` to `POST /auth/admin-enrolment`',
        },
      })
    ).toHaveLength(1);
  });
});

describe('the operations a form may post to', () => {
  const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

  it("are the contract's answer, cancel and language choice (#1365), each id an interaction id", () => {
    const { actions } = loadFormContract();
    expect(actions.map((action) => action.path)).toEqual([
      '/interaction/v1-rc.0/{interactionId}/answer',
      '/interaction/v1-rc.0/{interactionId}/cancel',
      '/interaction/v1-rc.0/{interactionId}/locale',
    ]);
    const posts = (path: string) =>
      actions.some((action) => new RegExp(action.pattern).test(path));
    expect(posts(`/interaction/v1-rc.0/${ID}/answer`)).toBe(true);
    expect(posts(`/interaction/v1-rc.0/${ID}/cancel`)).toBe(true);
    expect(posts(`/interaction/v1-rc.0/${ID}/locale`)).toBe(true);
    for (const path of [
      `/interaction/v1-rc.0/${ID}`,
      `/interaction/v1-rc.0/${ID}/personal`,
      '/interaction/v1-rc.0/x/answer',
      `/interaction/v1-rc.0/${ID}/answer?x=1`,
      `/interaction/v1-rc.0/${ID}/locale?locale=de`,
      `/interactionXv1-rc.0/${ID}/answer`,
      `/ui/interaction/v1-rc.0/${ID}/answer`,
    ]) {
      expect(posts(path), path).toBe(false);
    }
  });

  it('are refused when the contract has none, or a path parameter without a whole pattern', () => {
    const form = { content: { 'application/x-www-form-urlencoded': {} } };
    const contract = (schema: object) => ({
      paths: {
        '/a/{id}': {
          post: {
            parameters: [{ name: 'id', in: 'path', schema }],
            requestBody: form,
          },
        },
      },
      components: { schemas: { Id: { pattern: '^[a-z]{3}$' } } },
    });
    expect(
      formActionsOf(contract({ $ref: '#/components/schemas/Id' }))
    ).toEqual([{ path: '/a/{id}', pattern: '^/a/(?:[a-z]{3})$' }]);
    expect(() => formActionsOf(contract({ pattern: '[a-z]{3}' }))).toThrow(
      /no anchored pattern/
    );
    expect(() => formActionsOf(contract({}))).toThrow(/no anchored pattern/);
    expect(() => formActionsOf({ paths: { '/a': { get: {} } } })).toThrow(
      /no POST operation/
    );
  });
});

describe('fixtures/flows', () => {
  it('parse: the self-test runs them on the fixture origin', () => {
    expect(
      loadFlows(join(UI_CHECKS_ROOT, 'fixtures/flows')).map(
        (candidate) => candidate.name
      )
    ).toEqual(['password']);
  });
});

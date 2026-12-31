import { beforeEach, describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { ConsoleView, RealmSummary } from '../../server/console-data';
import type { ImportPlan } from '../../server/realm-file';
import {
  answerStepUp,
  button,
  closeStepUp,
  expectSentTo,
  follow,
  heading,
  link,
  loadPage,
  main,
  type Now,
  posts,
  press,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as RealmFileRoute } from './realm-file';
import { Route as ImportRoute } from './realm-file_.import';

/**
 * The ways through the realm file screens that no replay takes (graphs/flows/admin/realm-file): a file that cannot be
 * read or that the realm refuses, a plan with deletions, with a security change or that moved, an import that does not
 * run, and the promotion of a sandbox with what the admin selects. The pages are the real ones. The import route's
 * answers and what a loader reads are the test's: the fake realm that plans an import runs in Node alone.
 */

const shown = vi.hoisted(() => ({ view: undefined as unknown }));

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/realm-file', () => ({ loadRealmFileImport: vi.fn() }));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => shown.view }));

const LIVE: RealmSummary = {
  id: '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6',
  name: 'Acme',
  issuer: 'https://acme.example',
  operator: false,
  sandboxOf: null,
};
const SANDBOX: RealmSummary = {
  id: '8e2f3a4b-5c6d-4e7f-8a91-b2c3d4e5f607',
  name: 'Acme sandbox',
  issuer: 'https://sandbox.acme.example',
  operator: false,
  sandboxOf: LIVE.id,
};
const UNPAIRED: RealmSummary = {
  ...LIVE,
  id: '3e4f5a6b-7c8d-4e9f-8a0b-1c2d3e4f5a6b',
  name: 'Globex',
  issuer: 'https://globex.example',
};

/** The realm the pages act on, by what the graph says of its pair. */
const VIEWS: Readonly<Record<string, ConsoleView>> = {
  unpaired: { ...VIEW, realms: [VIEW.realm, UNPAIRED], selected: UNPAIRED },
  liveOfPair: { ...VIEW, realms: [VIEW.realm, LIVE, SANDBOX], selected: LIVE },
  sandboxOfPair: {
    ...VIEW,
    realms: [VIEW.realm, LIVE, SANDBOX],
    selected: SANDBOX,
  },
};

const IMPORT_URL = '/actions/realm-import';
const PLANNING = 'Planning the import…';
const PRUNE = 'Delete what the source leaves out';
const APPLY = 'Apply this plan';
const LOST = 'The console stopped answering';
const CEILING = '/policies/posture/maxEnvironmentLaxity';
const ISSUE = { pointer: '/file/hosts', message: 'is not a section' };
const SECRET = 'shown-in-this-test-alone';

/** The files an admin picks. */
const FILE = {
  format: 'urn:qauth:realm-file:v1-rc.0',
  realm: 'Acme',
  policies: { password: { minLength: 14 } },
};
const PICKED: Readonly<Record<string, string>> = {
  readable: JSON.stringify(FILE),
  notJson: '["a list is no realm file"]',
  tooLarge: ' '.repeat(1_000_001),
};

type Change = ImportPlan['changes'][number];
const LONGER_PASSWORD: Change = {
  section: 'policies',
  key: null,
  path: 'password.minLength',
  op: 'update',
  before: 12,
  after: 14,
  direction: 'tightening',
  class: 'write',
  effects: [],
  permissions: ['realms.policies.write'],
  scopes: ['qauth:admin:write'],
  secret: false,
  environmentBound: false,
  needsSecret: false,
  selected: false,
};
const LONGER_IDLE: Change = {
  ...LONGER_PASSWORD,
  path: 'sessions.idleTimeoutMinutes',
  before: 30,
  after: 60,
  direction: 'loosening',
  class: 'security',
  permissions: ['realms.policies.security'],
  scopes: ['qauth:admin:security'],
};
const DELETED_ROLE: Change = {
  ...LONGER_IDLE,
  section: 'roles',
  key: 'support',
  path: '',
  op: 'delete',
  before: { role: 'support' },
  after: null,
  direction: 'tightening',
};

/** Each way an import is not planned, or does not run, and what the page says of it. */
const TROUBLES = [
  [
    { kind: 'refused', status: 409, code: 'conflict' },
    'refused the operation (conflict)',
  ],
  [
    { kind: 'signInAgain', url: '/auth/login?fresh&returnTo=%2Frealm-file' },
    'This operation needs a sign-in from the last five minutes.',
  ],
  ['signed out', 'Your session ended. Sign in again to go on.'],
  ['lost', LOST],
] as const;

/** A request of the page to the import route that waits for its answer. */
interface Posted {
  readonly body: Readonly<Record<string, unknown>>;
  readonly answer: (response: Response) => void;
  readonly lose: (error: Error) => void;
}

/** A walk's start, but for what it is about. */
const START = {
  realm: 'unpaired',
  picked: 'readable',
  changes: 'some',
  planClass: 'write',
  secrets: 'none',
  madeSecrets: false,
  issued: false,
};
const PICK = { event: 'PICK', then: { picked: 'readable' } };

const alert = page.getByRole('alert');
const dialog = page.getByRole('dialog');
const picker = page.getByLabelText('Realm file', { exact: true });
const checkbox = (name: string) =>
  page.getByRole('checkbox', { name, exact: true });

// outside replay: the replay takes the shortest way to each exit, which has no plan of a promotion and no failure
describe('admin.realm-file, on the page', () => {
  let imports: Posted[];
  let answered: number;
  /** The state the page is in. */
  let at: string;
  let prune: boolean;
  let plan: ImportPlan;
  let plans: number;
  let troubles: number;
  /** What the last failure says on the page. */
  let problem: string;
  /** Where a page of the promotion was asked for, when the walk did not begin there. */
  let address: string | undefined;

  beforeEach(() => {
    imports = [];
    answered = 0;
    at = 'idle';
    prune = false;
    plans = 0;
    troubles = 0;
    problem = '';
    address = undefined;
    const toStepUp = globalThis.fetch;
    vi.stubGlobal('fetch', (url: string, init?: RequestInit) =>
      url === IMPORT_URL
        ? new Promise<Response>((answer, lose) => {
            imports.push({
              body: JSON.parse(String(init?.body)) as Posted['body'],
              answer,
              lose,
            });
          })
        : toStepUp(url, init)
    );
  });

  /** The page's request of the import route that nobody answered yet. */
  const asked = async (): Promise<Posted> => {
    await expect.poll(() => imports.length).toBe(answered + 1);
    return imports[answered] as Posted;
  };
  const answerImport = async (result: object) => {
    const { answer } = await asked();
    answered += 1;
    answer(Response.json(result));
  };
  const expectNothingSent = () => expect(imports).toHaveLength(answered);

  /** Answers the page's request of the import route with its next trouble. */
  const nextTrouble = async () => {
    const [result, words] = TROUBLES[troubles % TROUBLES.length] ?? TROUBLES[0];
    troubles += 1;
    problem = words;
    if (typeof result === 'object') return answerImport(result);
    const { answer, lose } = await asked();
    answered += 1;
    if (result === 'lost') lose(new TypeError('Failed to fetch'));
    else answer(new Response(null, { status: 401 }));
  };

  const deletes = (now: Now) => prune && now['deletions'] === 'some';
  const selects = (now: Now) => now['selection'] === 'some';
  /** What the import route plans: another digest each time, as a realm that moved gives. */
  const planned = (now: Now, promotion: boolean): ImportPlan => {
    const security = now['planClass'] === 'security';
    plans += 1;
    plan = {
      realmId: (shown.view as ConsoleView).selected.id,
      source: promotion
        ? {
            type: 'sandbox',
            realmId: SANDBOX.id,
            select: selects(now) ? [CEILING] : [],
          }
        : { type: 'file', realmId: null, select: [] },
      baseVersion: plans,
      prune,
      digest: String(plans).padStart(43, 'D'),
      class: security ? 'security' : 'write',
      effects: [],
      permissions: security
        ? ['realms.policies.security', 'realms.policies.write']
        : ['realms.policies.write'],
      scopes: [],
      approvalRequired: security,
      secretsToSet: now['secrets'] === 'listed' ? ['mail.smtp.password'] : [],
      warnings: [],
      changes:
        now['changes'] === 'none'
          ? []
          : [
              LONGER_PASSWORD,
              ...(security ? [LONGER_IDLE] : []),
              ...(deletes(now) ? [DELETED_ROLE] : []),
            ],
      onlyInRealm: [],
      withheld:
        promotion && !selects(now)
          ? [{ path: CEILING, reason: 'The environment ceiling.' }]
          : [],
    };
    return plan;
  };
  const done = (now: Now) => ({
    kind: 'done',
    status: 200,
    data: {
      ...plan,
      createdClientSecrets:
        now['madeSecrets'] === true
          ? [{ id: 'c1', client_id: 'acme-reports', clientSecret: SECRET }]
          : [],
    },
  });

  const openImport = () =>
    loadPage(ImportRoute, {
      realm: (shown.view as ConsoleView).selected,
      promotion: null,
    });
  const promotion = () => heading('Promote to live').query() !== null;
  /** What the page shows of the plan it has, whatever became of its import. */
  const planShown = async (now: Now) => {
    await expect.element(heading('The plan')).toBeVisible();
    const text = main();
    expect(text).toContain(`Plan digest: ${plan.digest}.`);
    if (now['changes'] === 'none') {
      expect(text).toContain('The realm already matches');
      await expect
        .element(page.getByRole('table', { name: 'Changes' }))
        .not.toBeInTheDocument();
    } else {
      const security = now['planClass'] === 'security';
      expect(text).toContain(
        `${plan.changes.length} change${plan.changes.length === 1 ? '' : 's'}:`
      );
      expect(text.includes('It holds a security change')).toBe(security);
      expect(text.includes('It holds no security change')).toBe(!security);
      await expect
        .element(page.getByRole('table', { name: 'Changes' }))
        .toBeVisible();
    }
    const deletions = page.getByRole('table', { name: 'Deletions' });
    if (deletes(now)) await expect.element(deletions).toBeVisible();
    else await expect.element(deletions).not.toBeInTheDocument();
    expect(main().includes('Nothing is deleted.')).toBe(!prune);
    expect(main().includes('The import deletes nothing')).toBe(
      prune && !deletes(now)
    );
    const setSecret = link('Set mail.smtp.password');
    if (now['secrets'] === 'listed')
      await expect.element(setSecret).toBeVisible();
    else await expect.element(setSecret).not.toBeInTheDocument();
  };
  const pickerShown = async (enabled: boolean) => {
    if (enabled) await expect.element(picker).toBeEnabled();
    else await expect.element(picker).toBeDisabled();
    if (prune) await expect.element(checkbox(PRUNE)).toBeChecked();
    else await expect.element(checkbox(PRUNE)).not.toBeChecked();
  };
  /** The apply the page sent: the plan it shows, by its digest, and what the plan was made from. */
  const applySent = async (now: Now) => {
    const { body } = await asked();
    expect(body).toMatchObject({
      action: 'apply',
      csrf: VIEW.csrf,
      realmId: plan.realmId,
      prune,
      planDigest: plan.digest,
      ...(promotion()
        ? {
            source: {
              type: 'sandbox',
              realmId: SANDBOX.id,
              select: selects(now) ? [CEILING] : [],
            },
          }
        : { file: FILE }),
    });
  };

  const states: Parameters<typeof walkPages>[1]['states'] = {
    idle: () => expect(main()).toBe(''),
    exportShown: async (now) => {
      const { selected } = shown.view as ConsoleView;
      await expect.element(heading('Realm file')).toBeVisible();
      expect(main()).toContain(`Export the realm ${selected.name} as`);
      const file = `${selected.name.replace(' ', '_')}.realm.json`;
      const download = link(`Download ${file}`);
      await expect
        .element(download)
        .toHaveAttribute('href', `/realm-file/download?realm=${selected.id}`);
      await expect.element(download).toHaveAttribute('download', file);
      const promote = link('Promote the sandbox Acme sandbox to Acme');
      if (now['realm'] === 'unpaired')
        await expect.element(promote).not.toBeInTheDocument();
      else await expect.element(promote).toBeVisible();
    },
    fileImportShown: async () => {
      await expect
        .element(heading('Review diff and import a realm file'))
        .toBeVisible();
      expect(main()).toContain(
        `make to the realm ${(shown.view as ConsoleView).selected.name}.`
      );
      await pickerShown(true);
      await expect.element(alert).not.toBeInTheDocument();
      await expect.element(heading('The plan')).not.toBeInTheDocument();
      expectNothingSent();
    },
    unreadableFile: async (now) => {
      await expect
        .element(alert)
        .toHaveTextContent(
          now['picked'] === 'tooLarge'
            ? 'The file is larger than 1 MB.'
            : 'The file is not a realm file: it is not a JSON object.'
        );
      await pickerShown(true);
      expectNothingSent();
    },
    planning: async () => {
      const { body } = await asked();
      expect(body).toMatchObject({
        action: 'plan',
        csrf: VIEW.csrf,
        realmId: (shown.view as ConsoleView).selected.id,
        prune,
        file: FILE,
      });
      await expect
        .element(page.getByRole('status').filter({ hasText: PLANNING }))
        .toBeVisible();
      await pickerShown(false);
      await expect.element(heading('The plan')).not.toBeInTheDocument();
    },
    invalidFile: async () => {
      await expect
        .poll(() => alert.query()?.textContent)
        .toContain('The realm file cannot be imported into this realm.');
      expect(alert.element().textContent).toContain('/hosts is not a section');
      expect(alert.element().textContent).toContain('trace-1');
      await expect.element(button(APPLY)).not.toBeInTheDocument();
      await pickerShown(true);
    },
    planNotMade: async () => {
      await expect.poll(main).toContain(problem);
      await expect.element(button(APPLY)).not.toBeInTheDocument();
      await pickerShown(true);
    },
    // The server's own step: the page before it is still there, or none.
    planningPromotion: () =>
      address === undefined ? expect(main()).toBe('') : expectSentTo(address),
    reviewing: async (now) => {
      await planShown(now);
      expectNothingSent();
      if (now['changes'] === 'none')
        await expect.element(button(APPLY)).toBeDisabled();
      else await expect.element(button(APPLY)).toBeEnabled();
      if (!promotion()) return pickerShown(true);
      await expect.element(picker).not.toBeInTheDocument();
      if (selects(now)) await expect.element(checkbox(CEILING)).toBeChecked();
      else await expect.element(checkbox(CEILING)).not.toBeChecked();
      if (prune) await expect.element(checkbox(PRUNE)).toBeChecked();
      else await expect.element(checkbox(PRUNE)).not.toBeChecked();
      await expect.element(button('Update the plan')).toBeEnabled();
    },
    applyingWrites: async (now) => {
      await applySent(now);
      await planShown(now);
      await expect.element(dialog).not.toBeInTheDocument();
      await expect.element(button(APPLY)).toBeDisabled();
    },
    steppingUp: async (now) => {
      await applySent(now);
      await answerImport({
        kind: 'approval',
        approval: {
          approvalId: 'a1',
          approvalUrl: 'https://acme.example/approvals/a1',
          twoAdmin: 'recommended',
          approvalsRequired: 1,
          eligibleApprovers: 1,
          title: 'Apply a realm-file import',
          expiresAt: '2026-12-30T10:05:00Z',
        },
      });
      await expect.poll(main).toContain('Waiting for the approval…');
      expect(main()).toContain('Approval needed');
      expect(posts().at(-1)).toMatchObject({
        action: 'continue',
        approvalId: 'a1',
      });
      await expect.element(dialog).toBeVisible();
    },
    notApplied: async (now) => {
      await expect.poll(main).toContain(problem);
      if (now['issued'] === true)
        expect(main()).toContain('/hosts is not a section');
      await planShown(now);
      await expect.element(button(APPLY)).toBeEnabled();
    },
    planMoved: async (now) => {
      await expect
        .poll(main)
        .toContain('The plan changed since you reviewed it');
      await planShown(now);
      await expect.element(button(APPLY)).toBeDisabled();
      await expect.element(button('Plan again')).toBeEnabled();
    },
    applied: async (now) => {
      await expect.poll(main).toContain('The import ran.');
      await expect.element(dialog).not.toBeInTheDocument();
      expect(document.activeElement?.hasAttribute('data-outcome')).toBe(true);
      await expect.element(button(APPLY)).toBeDisabled();
      const secret = page.getByRole('group', {
        name: 'The client secret of acme-reports',
      });
      if (now['madeSecrets'] === true)
        await expect.element(secret.getByText(SECRET)).toBeVisible();
      else await expect.element(secret).not.toBeInTheDocument();
    },
    left: () =>
      expectSentTo(
        `/realm-file?realm=${(shown.view as ConsoleView).selected.id}`
      ),
  };

  /** Turns the box of a promotion's form as `on` says. */
  const turn = async (name: string, on: boolean) => {
    const box = checkbox(name);
    if ((box.element() as HTMLInputElement).checked !== on)
      await userEvent.click(box);
  };

  walkPages('admin/realm-file', {
    open: (now) => {
      shown.view = VIEWS[String(now['realm'])];
    },
    states: Object.fromEntries(
      Object.entries(states).map(([state, check]) => [
        state,
        async (now: Now) => {
          at = state;
          await check(now);
        },
      ])
    ),
    events: {
      OPEN_EXPORT: () => loadPage(RealmFileRoute, undefined),
      OPEN_IMPORT: openImport,
      OPEN_PROMOTION: () => {
        shown.view = VIEWS['liveOfPair'];
      },
      IMPORT: async () => {
        await follow('Review and import a realm file');
        await expectSentTo(
          `/realm-file/import?realm=${(shown.view as ConsoleView).selected.id}`
        );
        await openImport();
      },
      PROMOTE: async () => {
        await follow('Promote the sandbox Acme sandbox to Acme');
        address = `/realm-file/import?realm=${LIVE.id}&source=sandbox`;
        // The link leads to the live realm of the pair, from the sandbox too.
        shown.view = VIEWS['liveOfPair'];
      },
      NAVIGATE: async () => {
        if (dialog.query() !== null) await closeStepUp();
        await follow(
          at === 'exportShown' ? 'Realm file' : 'Back to the realm file'
        );
      },
      PICK: async (now) => {
        const name = String(now['picked']);
        await userEvent.upload(
          picker,
          new File([PICKED[name] ?? ''], `${name}.json`, {
            type: 'application/json',
          })
        );
      },
      TOGGLE_PRUNE: async () => {
        prune = !prune;
        await userEvent.click(checkbox(PRUNE));
      },
      UPDATE_PLAN: async (now) => {
        prune = now['prune'] === 'on';
        await turn(CEILING, selects(now));
        await turn(PRUNE, prune);
        await press('Update the plan');
        const query = new URLSearchParams({
          realm: LIVE.id,
          source: 'sandbox',
        });
        if (selects(now)) query.set('select', CEILING);
        if (prune) query.set('prune', 'true');
        address = `/realm-file/import?${query.toString()}`;
      },
      APPLY: async (now) => {
        // What the last try says, and the dialog it left, give way to this one.
        if (dialog.query() !== null) await closeStepUp();
        await press(APPLY);
        if (now['planClass'] !== 'security') return;
        await expect.element(dialog).toBeVisible();
        expectNothingSent();
        await press('Continue to approval');
      },
      PLAN_AGAIN: async (now) => {
        if (dialog.query() !== null) await closeStepUp();
        await press('Plan again');
        const query = new URLSearchParams({
          realm: LIVE.id,
          source: 'sandbox',
        });
        if (prune) query.set('prune', 'true');
        if (selects(now)) query.set('select', CEILING);
        address = `/realm-file/import?${query.toString()}`;
      },
      DONE: (now) => {
        switch (at) {
          case 'planning':
            return answerImport({ kind: 'plan', plan: planned(now, false) });
          case 'planningPromotion':
            return loadPage(ImportRoute, {
              realm: LIVE,
              query: {
                promotion: true,
                prune,
                select: selects(now) ? [CEILING] : [],
                dropped: false,
              },
              promotion: {
                kind: 'plan',
                plan: planned(now, true),
                sandbox: SANDBOX,
              },
            });
          case 'steppingUp':
            return answerStepUp(done(now));
          default:
            return answerImport(done(now));
        }
      },
      'FAIL.invalid': () =>
        answerImport({ kind: 'invalid', issues: [ISSUE], traceId: 'trace-1' }),
      'FAIL.notPlanned': nextTrouble,
      'FAIL.moved': () => {
        const moved = { kind: 'refused', status: 409, code: 'plan_changed' };
        return at === 'steppingUp' ? answerStepUp(moved) : answerImport(moved);
      },
      'FAIL.notRun': (now) => {
        if (at === 'steppingUp') {
          problem = 'The approval was declined: the operation did not run.';
          return answerStepUp({ kind: 'closed', reason: 'denied' });
        }
        if (now['issued'] !== true) return nextTrouble();
        problem = 'The realm file cannot be imported into this realm.';
        return answerImport({
          kind: 'refused',
          status: 422,
          code: 'unprocessable_content',
          issues: [ISSUE],
        });
      },
    },
    ways: [
      {
        what: 'from the export to the import, whose deletions are turned on and off again',
        given: START,
        events: [
          'OPEN_EXPORT',
          'IMPORT',
          'TOGGLE_PRUNE',
          'TOGGLE_PRUNE',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'away from the export',
        given: { ...START, realm: 'liveOfPair' },
        events: ['OPEN_EXPORT', 'NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'files that cannot be read',
        given: START,
        events: [
          'OPEN_IMPORT',
          { event: 'PICK', then: { picked: 'tooLarge' } },
          'TOGGLE_PRUNE',
          { event: 'PICK', then: { picked: 'notJson' } },
          'TOGGLE_PRUNE',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'each way a file is not planned, after one that cannot be read',
        given: START,
        events: [
          'OPEN_IMPORT',
          { event: 'PICK', then: { picked: 'notJson' } },
          PICK,
          'FAIL.notPlanned',
          PICK,
          'FAIL.notPlanned',
          PICK,
          'FAIL.notPlanned',
          PICK,
          'FAIL.notPlanned',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a file the realm refuses, whatever its deletions',
        given: START,
        events: [
          'OPEN_IMPORT',
          PICK,
          'FAIL.invalid',
          'TOGGLE_PRUNE',
          'FAIL.invalid',
          'TOGGLE_PRUNE',
          'FAIL.invalid',
          PICK,
          'FAIL.invalid',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a plan with deletions, without them, with none to make, and of another file',
        given: { ...START, planClass: 'security', secrets: 'listed' },
        events: [
          'OPEN_IMPORT',
          PICK,
          'DONE',
          'TOGGLE_PRUNE',
          { event: 'DONE', then: { deletions: 'some' } },
          'TOGGLE_PRUNE',
          'DONE',
          'TOGGLE_PRUNE',
          { event: 'DONE', then: { deletions: 'none' } },
          PICK,
          { event: 'DONE', then: { deletions: 'some' } },
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a file the realm already matches',
        given: { ...START, changes: 'none' },
        events: ['OPEN_IMPORT', PICK, 'DONE', 'NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'writes that do not run in each way, that moved, and that ran twice',
        given: START,
        events: [
          'OPEN_IMPORT',
          PICK,
          'DONE',
          'APPLY',
          'FAIL.notRun',
          'APPLY',
          'FAIL.notRun',
          'APPLY',
          'FAIL.notRun',
          'APPLY',
          'FAIL.notRun',
          'APPLY',
          'FAIL.moved',
          'PLAN_AGAIN',
          'DONE',
          'APPLY',
          'DONE',
          'PLAN_AGAIN',
          'DONE',
          'APPLY',
          'DONE',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a file refused as it is applied, member by member',
        given: { ...START, issued: true },
        events: [
          'OPEN_IMPORT',
          PICK,
          'DONE',
          'APPLY',
          'FAIL.notRun',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a security change declined, tried again and moved',
        given: { ...START, planClass: 'security' },
        events: [
          'OPEN_IMPORT',
          PICK,
          'DONE',
          'APPLY',
          'FAIL.notRun',
          'APPLY',
          'FAIL.moved',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'the promotion of a sandbox, from its export, with each selection, moved and made',
        given: {
          ...START,
          realm: 'sandboxOfPair',
          planClass: 'security',
          secrets: 'listed',
          madeSecrets: true,
        },
        events: [
          'OPEN_EXPORT',
          'PROMOTE',
          'DONE',
          {
            event: 'UPDATE_PLAN',
            then: { selection: 'some', prune: 'off' },
          },
          'DONE',
          { event: 'UPDATE_PLAN', then: { selection: 'none', prune: 'on' } },
          { event: 'DONE', then: { deletions: 'some' } },
          { event: 'UPDATE_PLAN', then: { selection: 'some', prune: 'on' } },
          { event: 'DONE', then: { deletions: 'none' } },
          'APPLY',
          'FAIL.moved',
          'PLAN_AGAIN',
          { event: 'DONE', then: { deletions: 'some' } },
          'APPLY',
          'DONE',
          'PLAN_AGAIN',
          { event: 'DONE', then: { deletions: 'none' } },
          'NAVIGATE',
        ],
        ends: 'left',
      },
    ],
  });
});

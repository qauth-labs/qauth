import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  createFakeRealmPolicies,
  type FakeRealmPolicies,
} from '../../testing/fake-realm-policies';
import {
  answerStepUp,
  button,
  expectRunning,
  expectSentTo,
  field,
  heading,
  loadPage,
  loseStepUp,
  main,
  type Now,
  posts,
  press,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as EmailRoute } from './settings/email';
import { Route as RetentionRoute } from './settings/retention';
import { Route as SessionsRoute } from './settings/sessions';

/**
 * The ways through the realm settings form that no replay takes (graphs/flows/admin/realm-settings): a new SMTP
 * password sealed first, a security change, a preview and a save that fail, and every way back. The twelve screens are
 * one form with other settings in it, so three stand for them: a write, a security change, and the password. The page is
 * the real one; a preview and a save are judged by the fake realm's policies, and each failure is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/realm-settings', () => ({ loadRealmPolicies: vi.fn() }));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const REALM_ID = VIEW.selected.id;
const UPDATE = 'realms.policies.update';
const PASSWORD = 'typed-in-this-test-alone';
const FRESH_SIGN_IN = '/auth/login?fresh&returnTo=%2Fsettings%2Fsessions';

const number = (name: string) =>
  page.getByRole('spinbutton', { name, exact: true });

/** The three screens: the setting each walk changes, and what it was and becomes. */
const SCREENS = {
  sessions: {
    route: SessionsRoute,
    heading: 'Sessions and tokens',
    path: 'tokens.accessTokenLifespanSeconds',
    control: () => number('Access token lifetime (seconds)'),
    saved: 900,
    next: 600,
  },
  retention: {
    route: RetentionRoute,
    heading: 'Event retention',
    path: 'retention.userEventDays',
    control: () => number('User events (days)'),
    saved: 90,
    next: 30,
  },
  email: {
    route: EmailRoute,
    heading: 'Email',
    path: 'mail.fromName',
    control: () => field('Sender name'),
    saved: 'QAuth',
    next: 'Acme sign-in',
  },
} as const;
const screenOf = (now: Now) => SCREENS[now['screen'] as keyof typeof SCREENS];

const REVIEW = 'Review the change';
const RESET = 'Undo my edits';
const changes = page.getByRole('table', {
  name: 'The changes this save makes',
});
const alert = page.getByRole('alert');

// outside replay: the replay takes the shortest way to each exit, which is a write's
describe('admin.realm-settings, on the page', () => {
  let policies: FakeRealmPolicies;
  /** What the last failure says on the page. */
  let problem = '';

  /** The change the page's last request asks for, as the fake realm's policies judge it. */
  const asked = () => {
    const request = posts().at(-1)?.['request'] as { readonly body: unknown };
    const diff = policies.diff(REALM_ID, request.body);
    if (diff.kind === 'refused')
      throw new Error(`the realm refuses the change: ${diff.code}`);
    return diff;
  };
  const preview = (before?: unknown) => {
    const { class: strictest, changes: changed } = asked();
    const security = strictest === 'security';
    return {
      kind: 'preview',
      preview: {
        etag: '"realm-1"',
        class: strictest,
        effects: [],
        permissions: [],
        scopes: [],
        approvalRequired: security,
        twoAdmin: security ? 'recommended' : null,
        eligibleApprovers: security ? 1 : null,
        changes:
          before === undefined
            ? changed
            : changed.map((change) => ({ ...change, before })),
      },
    };
  };
  const fail = async (words: string, answer: () => Promise<void>) => {
    problem = words;
    await answer();
  };
  const settingShown = async (now: Now, edited: boolean) => {
    const { control, saved, next } = screenOf(now);
    await expect
      .element(control())
      .toHaveValue(edited && now['edit'] === 'valid' ? next : saved);
    if (now['screen'] === 'email')
      await expect
        .element(field('Password'))
        .toHaveValue(edited && now['password'] === 'new' ? PASSWORD : '');
  };
  /** A review is on its way: nothing can be edited, undone or reviewed again under it. */
  const locked = async (now: Now) => {
    await expect.element(button(REVIEW)).toBeDisabled();
    await expect.element(button(REVIEW)).toHaveAttribute('aria-busy', 'true');
    await expect.element(button(RESET)).toBeDisabled();
    await expect.element(screenOf(now).control()).toBeDisabled();
    if (now['screen'] === 'email')
      await expect.element(field('Password')).toBeDisabled();
    await expect.element(alert).not.toBeInTheDocument();
  };
  /** After Undo my edits, on either state it is pressed in. */
  const undone = async (now: Now) => {
    await settingShown(now, false);
    await expect.element(alert).not.toBeInTheDocument();
    await expect.element(button(REVIEW)).toBeDisabled();
    await expect.element(button(RESET)).toBeDisabled();
  };

  walkPages('admin/realm-settings', {
    open: () => {
      policies = createFakeRealmPolicies({
        realmIds: [REALM_ID],
        securityOperations: [],
      });
    },
    events: {
      OPEN_PAGE: () => undefined,
      REVIEW: () => press(REVIEW),
      RESET: () => press(RESET),
      SAVE: (now) =>
        now['saveClass'] === 'write'
          ? press('Save changes')
          : saveThroughStepUp(),
      CANCEL: () => press('Back to editing'),
      DONE: async (now) => {
        const last = posts().at(-1);
        // The loader's answer: the page opens, and the admin edits it as the walk says.
        if (last === undefined) {
          await loadPage(screenOf(now).route, {
            kind: 'shown',
            realm: VIEW.selected,
            policies: policies.representation(REALM_ID),
            facts: { passkeyRelyingParty: null, botChallenge: null },
          });
          if (now['edit'] === 'valid')
            await userEvent.fill(
              screenOf(now).control(),
              String(screenOf(now).next)
            );
          if (now['password'] === 'new')
            await userEvent.fill(field('Password'), PASSWORD);
          return;
        }
        if (last['operation'] === 'secrets.seal')
          return answerStepUp({
            kind: 'done',
            status: 200,
            data: {
              sealed: policies.seal(REALM_ID, UPDATE, '/mail/smtp/password'),
            },
          });
        if (last['action'] === 'preview') return answerStepUp(preview());
        asked().apply();
        return answerStepUp({
          kind: 'done',
          status: 200,
          data: { id: REALM_ID, policies: policies.representation(REALM_ID) },
        });
      },
      'FAIL.refused': () =>
        fail('The admin API refused the operation (conflict).', () =>
          answerStepUp({ kind: 'refused', status: 409, code: 'conflict' })
        ),
      'FAIL.session': () =>
        fail('Your session ended. Sign in again to go on.', () =>
          answerStepUp({ kind: 'signedOut' })
        ),
      'FAIL.unanswered': () =>
        fail('The console stopped answering', loseStepUp),
      'FAIL.moved': () =>
        fail(
          'Another admin changed these settings since this page loaded.',
          () => answerStepUp(preview('another value'))
        ),
      'FAIL.freshSignIn': () =>
        answerStepUp({ kind: 'signInAgain', url: FRESH_SIGN_IN }),
      'FAIL.notRun': () =>
        fail('The admin API refused the operation (precondition_failed).', () =>
          answerStepUp({
            kind: 'refused',
            status: 412,
            code: 'precondition_failed',
          })
        ),
    },
    states: {
      idle: () => expect(posts()).toEqual([]),
      // The server's own step: the page is not there yet.
      readingPolicies: () => expect(main()).toBe(''),
      editing: async (now) => {
        await expect.element(heading(screenOf(now).heading)).toBeVisible();
        await expect.element(changes).not.toBeInTheDocument();
        await expect.element(alert).not.toBeInTheDocument();
        await expect.element(screenOf(now).control()).toBeEnabled();
        expect(main()).not.toContain('Not the default');
      },
      sealingPassword: async (now) => {
        await expectRunning('secrets.seal');
        expect(posts().at(-1)).toMatchObject({
          request: {
            path: { realmId: REALM_ID },
            body: {
              operation: UPDATE,
              member: '/mail/smtp/password',
              value: PASSWORD,
            },
          },
        });
        await locked(now);
        // A press all the same: nothing is sealed twice, and no edit goes.
        const sent = posts().length;
        for (const name of [REVIEW, RESET])
          (button(name).element() as HTMLButtonElement).click();
        await settingShown(now, true);
        expect(posts()).toHaveLength(sent);
      },
      previewing: async (now) => {
        await expectRunning(UPDATE, 'preview');
        const body = JSON.stringify(posts().at(-1));
        // The patch has the sealed value, never the password.
        expect(body).not.toContain(PASSWORD);
        expect(body.includes('"sealed"')).toBe(now['password'] === 'new');
        // And the edit the page shows, where there is one.
        expect(body.includes(String(screenOf(now).next))).toBe(
          now['edit'] === 'valid'
        );
        await locked(now);
      },
      previewFailed: async (now) => {
        await expect.poll(() => alert.query()?.textContent).toContain(problem);
        await expect.element(changes).not.toBeInTheDocument();
        await expect.element(button(REVIEW)).toBeEnabled();
        await expect.element(button(RESET)).toBeEnabled();
        await expect.element(screenOf(now).control()).toBeEnabled();
        await settingShown(now, true);
      },
      reviewing: async (now) => {
        await expect.element(changes).toBeVisible();
        await expect.element(alert).not.toBeInTheDocument();
        const text = changes.element().textContent;
        if (now['edit'] === 'valid')
          expect(text).toContain(String(screenOf(now).next));
        expect(
          document.querySelector('tr[data-path="mail.smtp.password"]') !== null
        ).toBe(now['password'] === 'new');
        expect(main()).not.toContain(PASSWORD);
        await expect.element(button('Save changes')).toBeEnabled();
        await expect.element(button(REVIEW)).toBeDisabled();
        await expect.element(button(RESET)).toBeDisabled();
        await expect.element(screenOf(now).control()).toBeDisabled();
      },
      saving: async () => {
        await expectRunning(UPDATE);
        expect(posts().at(-1)).toMatchObject({
          request: { headers: { 'if-match': '"realm-1"' } },
        });
        await expect.element(page.getByRole('dialog')).not.toBeInTheDocument();
        await expect.element(button('Back to editing')).toBeDisabled();
      },
      steppingUp: async () => {
        await expectRunning(UPDATE);
        expect(posts().at(-1)).toMatchObject({
          request: { headers: { 'if-match': '"realm-1"' } },
        });
        await expect.element(page.getByRole('dialog')).toBeVisible();
      },
      notMade: async () => {
        // A security change's dialog is still over it.
        const over = page.getByRole('dialog');
        if (over.query() !== null)
          await userEvent.click(
            over.getByRole('button', { name: /^(Cancel|Close)$/ })
          );
        await expect.poll(main).toContain(problem);
        await expect.element(changes).toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
      },
      saved: async (now) => {
        await expect.poll(main).toContain('The settings are saved.');
        await expect.element(changes).not.toBeInTheDocument();
        await expect.element(button(REVIEW)).toBeDisabled();
        expect(document.activeElement?.hasAttribute('data-outcome')).toBe(true);
        if (now['edit'] === 'valid') {
          expect(main()).toContain('Not the default');
          expect(policies.valueOf(REALM_ID, screenOf(now).path)).toBe(
            screenOf(now).next
          );
        }
        if (now['password'] === 'new') {
          expect(main()).toContain('Secret: Set');
          await expect.element(field('Password')).toHaveValue('');
          expect(policies.representation(REALM_ID)).toMatchObject({
            mail: { smtp: { passwordSet: true } },
          });
        }
      },
      signInAgain: () => expectSentTo(FRESH_SIGN_IN),
    },
    taken: {
      'editing|RESET|0': undone,
      'previewFailed|RESET|0': undone,
      'reviewing|CANCEL|0': (now) => settingShown(now, true),
      'notMade|CANCEL|0': (now) => settingShown(now, true),
    },
    ways: [
      {
        what: 'a write whose preview fails in every way, that is put off, not saved twice, then saved',
        events: [
          'OPEN_PAGE',
          'DONE',
          'REVIEW',
          'FAIL.refused',
          'REVIEW',
          'FAIL.session',
          'REVIEW',
          'FAIL.unanswered',
          'REVIEW',
          'FAIL.moved',
          'REVIEW',
          'DONE',
          'CANCEL',
          'REVIEW',
          'DONE',
          'SAVE',
          'FAIL.refused',
          'SAVE',
          'FAIL.unanswered',
          'SAVE',
          'DONE',
        ],
        ends: 'saved',
      },
      {
        what: 'a security change not run, left, unanswered, then run',
        given: { screen: 'retention', saveClass: 'security' },
        events: [
          'OPEN_PAGE',
          'DONE',
          'REVIEW',
          'DONE',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          'DONE',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.unanswered',
          'SAVE',
          'DONE',
        ],
        ends: 'saved',
      },
      {
        what: 'a new SMTP password that is not sealed three times, then sealed and saved',
        given: {
          screen: 'email',
          edit: 'none',
          password: 'new',
          saveClass: 'security',
        },
        events: [
          'OPEN_PAGE',
          'DONE',
          'REVIEW',
          'FAIL.refused',
          'REVIEW',
          'FAIL.session',
          'REVIEW',
          'FAIL.unanswered',
          'REVIEW',
          'DONE',
          'DONE',
          'SAVE',
          'DONE',
        ],
        ends: 'saved',
      },
      {
        what: 'a new password and a new sender, sealed, reviewed and saved together',
        given: { screen: 'email', password: 'new', saveClass: 'security' },
        events: ['OPEN_PAGE', 'DONE', 'REVIEW', 'DONE', 'DONE', 'SAVE', 'DONE'],
        ends: 'saved',
      },
      {
        what: 'a new password and a new sender undone after the password was not sealed',
        given: { screen: 'email', password: 'new', saveClass: 'security' },
        events: ['OPEN_PAGE', 'DONE', 'REVIEW', 'FAIL.unanswered', 'RESET'],
        ends: 'editing',
      },
      {
        what: 'the edits undone',
        events: ['OPEN_PAGE', 'DONE', 'RESET'],
        ends: 'editing',
      },
      {
        what: 'a new password and a new sender undone after a preview that failed',
        given: {
          screen: 'email',
          password: 'new',
          saveClass: 'security',
        },
        events: ['OPEN_PAGE', 'DONE', 'REVIEW', 'DONE', 'FAIL.moved', 'RESET'],
        ends: 'editing',
      },
      {
        what: 'a preview that asks for a fresh sign-in',
        events: ['OPEN_PAGE', 'DONE', 'REVIEW', 'FAIL.freshSignIn'],
        ends: 'signInAgain',
      },
    ],
  });
});

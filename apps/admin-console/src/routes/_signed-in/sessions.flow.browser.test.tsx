import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  answerStepUp,
  button,
  closeStepUp,
  expectRunning,
  expectSentTo,
  follow,
  heading,
  link,
  loadPage,
  main,
  type Now,
  posts,
  press,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as SessionsRoute } from './sessions';

/**
 * The ways through the realm sessions page that no replay takes (graphs/flows/admin/realm-sessions): the ended
 * sessions, a list of more than one page, a sign-out on record read again until it is done, a time that is half typed
 * or in the future, and a sign-out put off, not run and tried again. The page is the real one; what its loader and the
 * step-up function answer is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/realm-sessions', () => ({ loadRealmSessions: vi.fn() }));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
const consoleView = vi.hoisted(() => vi.fn());
vi.mock('../_signed-in', () => ({ useConsoleView: consoleView }));

const GLOBEX = {
  id: '3e4f5a6b-7c8d-4e9f-8a0b-1c2d3e4f5a6b',
  name: 'Globex',
  issuer: 'https://globex.example',
  operator: false,
  sandboxOf: null,
};
const REVOCATION_ID = 'f3000000-0000-4000-8000-000000000001';
const RETIRED_KID = 'token-2026-06';
const CURSOR = 'o:50';
const GRACE = {
  id: 'e1000000-0000-4000-8000-000000000001',
  displayName: 'Grace Hopper',
};
const NOTES = {
  client_id: 'notes',
  kind: 'admin_registered',
  verifiedDomain: {
    host: 'notes.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  newClient: false,
};

const session = (ended: boolean) => ({
  sessionId: 'e3000000-0000-4000-8000-0000000000a1',
  state: ended ? 'ended' : 'live',
  user: GRACE,
  kind: 'browser',
  signedInAt: '2026-11-18T09:00:00.000Z',
  createdAt: '2026-11-18T09:00:00.000Z',
  lastSeenAt: '2026-11-19T16:00:00.000Z',
  expiresAt: '2026-12-18T09:00:00.000Z',
  clients: [],
  end: ended
    ? {
        at: '2026-11-19T16:30:00.000Z',
        reason: 'admin',
        logoutDeliveries: [
          {
            client: NOTES,
            status: 'pending',
            queuedAt: '2026-11-19T16:30:00.000Z',
            attempts: 2,
            nextAttemptAt: null,
            lastStatusCode: 503,
            lastError: null,
            finishedAt: null,
          },
        ],
      }
    : null,
});

const signOutOf = (state: string, startedBy: unknown) =>
  state === 'none'
    ? null
    : state === 'unknown'
      ? { kind: 'not-found' }
      : {
          kind: 'shown',
          signOut: {
            id: REVOCATION_ID,
            reason: startedBy === 'keyRetirement' ? 'key_retired' : 'admin',
            retiredKid: startedBy === 'keyRetirement' ? RETIRED_KID : null,
            activeSince: null,
            state,
            total: 1200,
            ended: state === 'running' ? 300 : 1200,
            refreshFamilies: 1450,
            requestedBy: { type: 'user', userId: VIEW.subject },
            startedAt: '2026-11-19T16:30:00.000Z',
            updatedAt: '2026-11-19T16:30:00.000Z',
            finishedAt: state === 'running' ? null : '2026-11-19T16:40:00.000Z',
          },
        };

const OPEN = 'Sign the realm out';
const dialog = page.getByRole('alertdialog');
const phrase = dialog.getByRole('textbox');
const since = page.getByLabelText('Only what was used since (UTC, optional)', {
  exact: true,
});
const changes = page.getByRole('table', {
  name: 'The changes this save makes',
});
const PAST = '2026-01-02T09:30';

// outside replay: the replay takes the shortest way to each exit, on a realm no sign-out was started in
describe('admin.realm-sessions, on the page', () => {
  /** What the page now open was loaded with, beside what the walk itself says. */
  let shown = { tab: 'live', signOut: 'none', firstPage: true };
  let leftFor = '';

  const load = (now: Now) => {
    const selected = now['realm'] === 'other' ? GLOBEX : VIEW.selected;
    consoleView.mockReturnValue({
      ...VIEW,
      realms: [VIEW.realm, GLOBEX],
      selected,
    });
    return loadPage(SessionsRoute, {
      kind: 'shown',
      realm: selected,
      state: shown.tab,
      sessions:
        now['sessions'] === 'none' ? [] : [session(shown.tab === 'ended')],
      nextCursor: now['sessions'] === 'more' ? CURSOR : null,
      firstPage: shown.firstPage,
      signOut: signOutOf(shown.signOut, now['startedBy']),
      security: { 'realms.sessions.revokeAll': true },
    });
  };
  const showTab = (tab: string, name: string) => async (now: Now) => {
    await follow(name);
    await expectSentTo(tab === 'live' ? '/sessions' : '/sessions?state=ended');
    shown = { tab, signOut: 'none', firstPage: true };
    await load(now);
  };
  const readAgain = (signOut: string) => async (now: Now) => {
    await follow('Read the sign-out again');
    await expectSentTo(`/sessions?revocation=${REVOCATION_ID}`);
    shown = { tab: 'live', signOut, firstPage: true };
    await load(now);
  };

  walkPages('admin/realm-sessions', {
    open: (now) => {
      shown = {
        tab: String(now['tab']),
        signOut: String(now['signOut']),
        firstPage: true,
      };
      return load(now);
    },
    events: {
      SHOW_LIVE: showTab('live', 'Live'),
      SHOW_ENDED: (now) =>
        showTab(
          'ended',
          shown.signOut === 'completed' ? 'See the ended sessions' : 'Ended'
        )(now),
      NEXT_PAGE: async (now) => {
        await follow('Next page');
        const query = new URLSearchParams({
          ...(shown.tab === 'live' ? {} : { state: shown.tab }),
          cursor: CURSOR,
        });
        await expectSentTo(`/sessions?${query.toString()}`);
        shown = { ...shown, signOut: 'none', firstPage: false };
        await load(now);
      },
      READ_AGAIN: readAgain('running'),
      SIGN_OUT_FINISHED: readAgain('completed'),
      OPEN_USER: async () => {
        leftFor = `/users/${GRACE.id}?tab=sessions`;
        await follow(GRACE.displayName);
      },
      OPEN_KEY: async () => {
        leftFor = `/keys/${RETIRED_KID}`;
        await follow(RETIRED_KID);
      },
      NAVIGATE: async (now) => {
        leftFor =
          now['realm'] === 'other' ? `/users?realm=${GLOBEX.id}` : '/users';
        await follow('Users');
      },
      SET_SINCE: async (now) => {
        await userEvent.fill(since, '');
        if (now['since'] === 'past') await userEvent.fill(since, PAST);
        if (now['since'] === 'future')
          await userEvent.fill(since, '2999-01-01T00:00');
        // The month alone: the browser holds no date and time.
        if (now['since'] === 'halfTyped') {
          await userEvent.click(since);
          await userEvent.keyboard('12');
        }
      },
      SUBMIT: () => press(OPEN),
      TYPE: () => userEvent.fill(phrase, VIEW.selected.name),
      CONFIRM: () =>
        userEvent.click(dialog.getByRole('button', { name: OPEN })),
      CANCEL: async () => {
        if (dialog.query() === null) return press('Back to editing');
        const sent = posts().length;
        await userEvent.keyboard('{Escape}');
        await expect.element(button(OPEN)).toHaveFocus();
        expect(posts()).toHaveLength(sent);
      },
      SAVE: () => saveThroughStepUp(),
      DONE: () =>
        answerStepUp({
          kind: 'done',
          status: 202,
          data: { id: REVOCATION_ID },
        }),
      'FAIL.notRun': async () => {
        await answerStepUp({ kind: 'refused', status: 409, code: 'conflict' });
        await closeStepUp();
      },
    },
    states: {
      sessionsShown: async (now) => {
        const live = shown.tab === 'live';
        await expect
          .element(heading(live ? 'Live sessions' : 'Ended sessions'))
          .toBeVisible();
        await expect
          .element(link(live ? 'Live' : 'Ended'))
          .toHaveAttribute('aria-current', 'page');
        await expect.element(dialog).not.toBeInTheDocument();
        await expect.element(changes).not.toBeInTheDocument();
        // The form comes with the live sessions alone.
        await (live
          ? expect.element(button(OPEN)).toBeEnabled()
          : expect.element(button(OPEN)).not.toBeInTheDocument());

        const text = main();
        expect(text.includes('This is the realm you signed in to')).toBe(
          live && now['realm'] === 'own'
        );
        expect(link(GRACE.displayName).query() !== null).toBe(
          now['sessions'] !== 'none'
        );
        expect(link('Next page').query() !== null).toBe(
          now['sessions'] === 'more'
        );
        if (now['sessions'] === 'none')
          expect(text).toContain(
            !shown.firstPage
              ? 'No session is on this page.'
              : live
                ? 'No one is signed in to this realm.'
                : 'No ended session is on record.'
          );
        else if (!live) {
          expect(text).toContain('An admin ended it');
          expect(text).toContain('Being delivered, after 2 attempts');
        }

        expect(heading("The realm's sign-out").query() !== null).toBe(
          shown.signOut !== 'none'
        );
        expect(text.includes('The realm has no such sign-out.')).toBe(
          shown.signOut === 'unknown'
        );
        expect(link('Read the sign-out again').query() !== null).toBe(
          shown.signOut === 'running'
        );
        expect(page.getByRole('progressbar').query() !== null).toBe(
          shown.signOut === 'running'
        );
        expect(text.includes('No session it covers is left.')).toBe(
          shown.signOut === 'completed'
        );
      },
      confirming: async (now) => {
        await expect.element(dialog).toBeVisible();
        await expect
          .poll(() => dialog.element().textContent)
          .toContain(
            now['since'] === 'past'
              ? 'Every session used since January 2, 2026'
              : 'Every session of the realm ends.'
          );
        const confirm = dialog.getByRole('button', { name: OPEN });
        await ((phrase.element() as HTMLInputElement).value === ''
          ? expect.element(confirm).toBeDisabled()
          : expect.element(confirm).toBeEnabled());
      },
      reviewing: async () => {
        await expect.element(changes).toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
        await expect.element(button(OPEN)).toBeDisabled();
        await expect.element(since).toBeDisabled();
        await expect.element(dialog).not.toBeInTheDocument();
      },
      steppingUp: async (now) => {
        await expectRunning('realms.sessions.revokeAll');
        expect(JSON.stringify(posts().at(-1))).toContain(
          now['since'] === 'past'
            ? '{"activeSince":"2026-01-02T09:30:00.000Z"}'
            : '"body":{}'
        );
      },
      notMade: async () => {
        await expect
          .poll(main)
          .toContain('The admin API refused the operation (conflict).');
        await expect.element(changes).toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
      },
      signingOut: () => expectSentTo(`/sessions?revocation=${REVOCATION_ID}`),
      left: () => expectSentTo(leftFor),
    },
    taken: {
      'sessionsShown|SUBMIT|0': async () => {
        await expect.element(since).toHaveFocus();
        await expect
          .element(since)
          .toHaveAccessibleDescription(
            'Give a whole date and time, or leave the field empty.'
          );
      },
      'sessionsShown|SUBMIT|1': async () => {
        await expect.element(since).toHaveFocus();
        await expect
          .element(since)
          .toHaveAccessibleDescription('Give a time in the past.');
      },
    },
    ways: [
      {
        what: 'the ended sessions page by page, then the live ones',
        given: { sessions: 'last' },
        events: [
          { event: 'SHOW_ENDED', then: { sessions: 'more' } },
          { event: 'NEXT_PAGE', then: { sessions: 'none' } },
          { event: 'SHOW_LIVE', then: { sessions: 'more' } },
          { event: 'NEXT_PAGE', then: { sessions: 'last' } },
          'OPEN_USER',
        ],
        ends: 'left',
      },
      {
        what: 'a realm’s sign-out read again until it is done, and the key that started it',
        given: { signOut: 'running', startedBy: 'keyRetirement' },
        events: [
          { event: 'READ_AGAIN', then: { sessions: 'last' } },
          { event: 'SIGN_OUT_FINISHED', then: { sessions: 'none' } },
          'OPEN_KEY',
        ],
        ends: 'left',
      },
      {
        what: 'the sessions a completed sign-out ended',
        given: { signOut: 'completed', sessions: 'none' },
        events: [
          { event: 'SHOW_ENDED', then: { sessions: 'none' } },
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'another realm, with a sign-out it does not have',
        given: { realm: 'other', signOut: 'unknown' },
        events: ['NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'a time half typed, one in the future, and a sign-out put off, not run, then run',
        events: [
          { event: 'SET_SINCE', then: { since: 'halfTyped' } },
          'SUBMIT',
          { event: 'SET_SINCE', then: { since: 'future' } },
          'SUBMIT',
          { event: 'SET_SINCE', then: { since: 'empty' } },
          'SUBMIT',
          'CANCEL',
          { event: 'SET_SINCE', then: { since: 'past' } },
          'SUBMIT',
          'TYPE',
          'CONFIRM',
          'CANCEL',
          'SUBMIT',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'SUBMIT',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'DONE',
        ],
        ends: 'signingOut',
      },
    ],
  });
});

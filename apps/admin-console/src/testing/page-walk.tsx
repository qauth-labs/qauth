import {
  flowWalks,
  type WalkEvent,
  type WalkPath,
} from '@qauth-labs/shared-testing/flow-walk-browser';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import type { ComponentType } from 'react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';
import { render, type RenderResult } from 'vitest-browser-react';

import type { ConsoleView, RealmSummary } from '../server/console-data';
import {
  expectOutOfDateFocused,
  expectReviewFocused,
  pressOn,
  reviewIsOpen,
} from './review-focus';

/**
 * TEST SUPPORT: the walks of a flow graph on the console's own pages in Chromium, for the ways a browser replay
 * does not take. A test hands over a page's loader data, what each event is on the page and what each state
 * shows; {@link walkPages} does the events in order and looks at every state on the way.
 *
 * Two things of the page end here and not at a server: a post to the step-up function, which the test answers
 * ({@link answerStepUp}), and a page the browser is sent to, by a link, a form or the page's script, which is
 * noted ({@link sentTo}) and not loaded.
 */

/**
 * What the flow's context says on the page now: the start of the walk, with what each event's `then` said since. What an
 * effect of the graph sets is not in it.
 */
export type Now = WalkPath['given'];

const OPERATOR: RealmSummary = {
  id: '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01',
  name: 'Operator',
  issuer: 'https://operator.example',
  operator: true,
  sandboxOf: null,
};

/** The admin the pages are drawn for, on the operator realm: what `useConsoleView` answers. */
export const VIEW: ConsoleView = {
  displayName: 'Ada Admin',
  subject: 'a7000000-0000-4000-8000-0000000000a1',
  csrf: 'csrf-1',
  realm: OPERATOR,
  operator: true,
  realms: [OPERATOR],
  selected: OPERATOR,
};

export const button = (name: string | RegExp) =>
  page.getByRole('button', { name, exact: typeof name === 'string' });
export const link = (name: string | RegExp) =>
  page.getByRole('link', { name, exact: typeof name === 'string' });
export const heading = (name: string | RegExp) =>
  page.getByRole('heading', { name, exact: typeof name === 'string' });
export const field = (name: string) =>
  page.getByRole('textbox', { name, exact: true });
/** The page's own text, without a dialog over it. */
export const main = () => document.querySelector('main')?.textContent ?? '';
export const press = (name: string | RegExp) => pressOn(button(name));
export const follow = (name: string | RegExp) => userEvent.click(link(name));

/** A post of the page to the step-up function that waits for its answer. */
interface Posted {
  readonly body: Readonly<Record<string, unknown>>;
  readonly answer: (response: Response) => void;
  readonly lose: (error: Error) => void;
}

let posted: Posted[] = [];
let answered = 0;
let sent: string[] = [];
let screen: RenderResult | undefined;

/** Every request the page made of the step-up function, in order. */
export const posts = (): readonly Posted['body'][] =>
  posted.map(({ body }) => body);

/** The request that waits for its answer, once the page made it. */
async function waitingPost(): Promise<Posted> {
  await expect.poll(() => posted.length).toBeGreaterThan(answered);
  return posted[answered++] as Posted;
}

/** Answers the page's request as the step-up function does. */
export async function answerStepUp(result: object): Promise<void> {
  const { answer } = await waitingPost();
  answer(Response.json(result));
}

/** Fails the page's request: the console does not answer. */
export async function loseStepUp(): Promise<void> {
  const { lose } = await waitingPost();
  lose(new TypeError('Failed to fetch'));
}

/** The operation the page's last request names, while nobody answered it. */
export async function expectRunning(
  operation: string,
  action = 'start'
): Promise<void> {
  await expect.poll(() => posted.length).toBe(answered + 1);
  expect(posted.at(-1)?.body).toMatchObject({
    action,
    operation,
    csrf: VIEW.csrf,
  });
}

/** The page the browser was sent to last: its path and query on the console, or another site's address. */
export async function expectSentTo(address: string): Promise<void> {
  await expect.poll(() => sent.at(-1)).toBe(address);
}

/** The parts of a route that make its page. */
export interface PageRoute {
  readonly options: { readonly component?: unknown };
}

/** Loads the page of `route` with what its loader answers, in place of the page before it. */
export async function loadPage(route: PageRoute, data: unknown): Promise<void> {
  await screen?.unmount();
  vi.spyOn(
    route as unknown as { useLoaderData: () => unknown },
    'useLoaderData'
  ).mockReturnValue(data);
  const Page = route.options.component as ComponentType;
  screen = await render(
    <I18nProvider locale="en">
      <Page />
    </I18nProvider>
  );
}

/** Saves a reviewed change that needs an approval: the step-up dialog opens, and its Continue files it. */
export async function saveThroughStepUp(): Promise<void> {
  await press('Save changes');
  await press('Continue to approval');
}

/** Closes the step-up dialog over a change that did not run: the page under it says why. */
export const closeStepUp = () =>
  userEvent.click(
    page.getByRole('dialog').getByRole('button', { name: /^(Cancel|Close)$/ })
  );

/**
 * Answers that the admin API refused the change, and closes the step-up dialog where one is open over it. A change that
 * named an old version (412) closes its review, and the dialog with it.
 */
export async function refuseChange(
  status: number,
  code: string,
  issues?: readonly { readonly pointer: string; readonly message: string }[]
): Promise<void> {
  const dialog = page.getByRole('dialog');
  const open = dialog.query() !== null;
  await answerStepUp({ kind: 'refused', status, code, issues });
  if (status === 412) {
    await expect.element(dialog).not.toBeInTheDocument();
    await expectOutOfDateFocused();
  } else if (open) await closeStepUp();
}

/** What the console says over a page whose change could not be previewed: refused, signed out, or no answer. */
export const PREVIEW_FAILED = {
  refused: 'The admin API refused the operation (forbidden).',
  session: 'Your session ended. Sign in again to go on.',
  unanswered: /^The console stopped answering/,
};

/** What each failed answer to a change's preview is, by the event of the graph. */
export const PREVIEW_FAILURES = {
  'FAIL.refused': () =>
    answerStepUp({ kind: 'refused', status: 403, code: 'forbidden' }),
  'FAIL.session': () => answerStepUp({ kind: 'signedOut' }),
  'FAIL.unanswered': () => loseStepUp(),
};

/** Answers a change's preview as the admin API does: what it changes, and the version of the entry it read. */
export const answerPreview = (
  etag: string,
  changes: readonly {
    readonly path: string;
    readonly before: unknown;
    readonly after: unknown;
  }[]
) =>
  answerStepUp({
    kind: 'preview',
    preview: {
      class: 'security',
      approvalRequired: true,
      twoAdmin: false,
      eligibleApprovers: null,
      etag,
      changes: changes.map((change) => ({ ...change, direction: 'neutral' })),
    },
  });

/** The review called `title` is open over the page, with the diff and both its buttons. */
export async function expectReview(title: string): Promise<void> {
  await expect.element(heading(title)).toBeVisible();
  await expect
    .element(page.getByRole('table', { name: 'The changes this save makes' }))
    .toBeVisible();
  await expect.element(button('Save changes')).toBeEnabled();
  await expect.element(button('Back to editing')).toBeEnabled();
}

/** The page says why the change was not made, and its review stays. */
export async function expectNotMade(why: string): Promise<void> {
  await expect.poll(main).toContain(why);
  await expect.element(button('Save changes')).toBeEnabled();
}

export interface Way {
  readonly what: string;
  /** The state the way starts from, where another walk covers how to get there. */
  readonly from?: string;
  readonly given?: Now;
  readonly events: readonly WalkEvent[];
  readonly ends: string;
}

export interface PageWalks {
  /** Opens the page the flow starts on. */
  readonly open: (now: Now) => unknown;
  /** What each event of the graph is on the page. */
  readonly events: Readonly<Record<string, (now: Now) => unknown>>;
  /** What the page shows in each state it stops in. */
  readonly states: Readonly<Record<string, (now: Now) => unknown>>;
  /** What a transition shows beyond its state, by the name delurio gives it (`<state>|<event>|<alternative>`). */
  readonly taken?: Readonly<Record<string, (now: Now) => unknown>>;
  readonly ways: readonly Way[];
}

/**
 * One test for each way: the events happen on the page in order, and each state it stops in is looked at. A way names
 * each of its events, `DONE` too.
 */
export function walkPages(
  folder: string,
  { open, events, states, taken = {}, ways }: PageWalks
): void {
  const { walk } = flowWalks(folder, commands);
  /** A test that forgets an event or a state fails: nothing passes unseen. */
  const known = <T,>(of: Readonly<Record<string, T>>, name: string): T => {
    const found = of[name];
    if (found === undefined) throw new Error(`${folder}: ${name} has no check`);
    return found;
  };

  it.each(ways)('$what', ({ from, given, events: sends, ends }) =>
    walk({ from, given, events: sends, ends }, async (path) => {
      let now = path.given;
      const left = [...sends];
      await open(now);
      for (const [at, state] of path.states.entries()) {
        const next = path.transitions[at];
        const event = next?.split('|')[1];
        // A state that is left by itself is on no screen.
        if (event === 'always') continue;
        await known(states, state)(now);
        if (state.startsWith('reviewing') && reviewIsOpen())
          await expectReviewFocused();
        if (next === undefined || event === undefined) break;
        const send = left.shift();
        if (typeof send === 'object') now = { ...now, ...send.then };
        await known(events, event)(now);
        await taken[next]?.(now);
      }
      return { body: { outcome: ends } };
    })
  );
}

beforeEach(() => {
  posted = [];
  answered = 0;
  sent = [];
  vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
    if (url !== '/actions/step-up')
      return Promise.reject(new Error(`the page asked for ${url}`));
    return new Promise<Response>((answer, lose) => {
      posted.push({
        body: JSON.parse(String(init?.body)) as Posted['body'],
        answer,
        lose,
      });
    });
  });
  navigation.addEventListener('navigate', noteAndStay);
});

afterEach(async () => {
  navigation.removeEventListener('navigate', noteAndStay);
  await screen?.unmount();
  screen = undefined;
});

function noteAndStay(event: NavigateEvent): void {
  event.preventDefault();
  const to = new URL(event.destination.url);
  sent.push(
    to.origin === window.location.origin
      ? `${to.pathname}${to.search}`
      : to.href
  );
}

import {
  flowWalks,
  type WalkEvent,
  type WalkPath,
} from '@qauth-labs/shared-testing/flow-walk-browser';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import type { ReactElement } from 'react';
import { expect, it, onTestFinished, vi } from 'vitest';
import { commands, type Locator, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ConsoleView } from '../server/console-data';
import type { SearchAnswer } from '../server/search';
import type { PreviewResult, StepUpResult } from '../server/step-up';
import {
  expectOutOfDateFocused,
  expectReviewFocused,
  pressOn,
} from './review-focus';

/**
 * WHAT THE WALKS OF THE ACCOUNTS' PAGES AND THE SEARCH BOX SHARE (`*.flow.browser.test.tsx`): the signed-in
 * admin, the page in Chromium, which stays where it is, and the console's actions, whose answers are the test's.
 * Every review of a change is the same on each page (components/administration.tsx), so what a walk
 * does there and what it sees is said once.
 */

export const REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
const REALM = {
  id: REALM_ID,
  name: 'Operator',
  issuer: null,
  operator: true,
  sandboxOf: null,
};
export const VIEW: ConsoleView = {
  displayName: 'Ada Operator',
  subject: '5a2b3c4d-1e2f-4a3b-8c4d-5e6f7a8b9c0d',
  csrf: 'csrf-1',
  realm: REALM,
  operator: true,
  realms: [REALM],
  selected: REALM,
};

export const button = (name: string | RegExp) =>
  page.getByRole('button', { name, exact: true });
export const link = (name: string) =>
  page.getByRole('link', { name, exact: true });
export const heading = (name: string) =>
  page.getByRole('heading', { name, exact: true });
export const textbox = (name: string) =>
  page.getByRole('textbox', { name, exact: true });

/** Leaves the page by the link `name`, which leads to `to`. */
export const leavesBy = (name: string, to: string) => ({
  NAVIGATE: () => userEvent.click(link(name)),
  left: async (at: OpenPage) => {
    await expect.poll(() => at.wentTo()).toBe(to);
    await noReview();
  },
});

/** A call of the step-up function, or of the search action, as far as a test reads it. */
interface Post {
  readonly action: string;
  readonly request: { readonly body?: unknown };
  readonly q?: string;
}

/** What the test asks of the page between two events. */
export interface OpenPage {
  /** Where the page went last, by a link or by itself. The page of a test stays where it is. */
  wentTo(): string | null;
  /** Loads the page again, as a link to its own address does. */
  reload(): Promise<void>;
  /** What the page posted to the console, in order. */
  readonly posts: readonly Post[];
  /** Whether the page gave up its last post. */
  gaveUp(): boolean;
  answer(result: StepUpResult | PreviewResult | SearchAnswer): void;
  /** The console stops answering. */
  drop(): void;
}

/** Opens a page. Vitest unmounts it and takes the stubs away after the test. */
async function open(content: () => ReactElement): Promise<OpenPage> {
  let href: string | null = null;
  // A link that is followed and a page that loads another both come here, and neither leaves the test's page.
  const leave = (event: NavigateEvent) => {
    event.preventDefault();
    const { pathname, search } = new URL(event.destination.url);
    href = `${pathname}${search}`;
  };
  window.navigation.addEventListener('navigate', leave);
  onTestFinished(() =>
    window.navigation.removeEventListener('navigate', leave)
  );
  const posts: Post[] = [];
  let resolve: ((answer: Response) => void) | undefined;
  let reject: ((error: Error) => void) | undefined;
  let signal: AbortSignal | null | undefined;
  vi.stubGlobal(
    'fetch',
    vi.fn((_url: string, init?: RequestInit) => {
      posts.push(JSON.parse(String(init?.body)) as Post);
      signal = init?.signal;
      return new Promise<Response>((answered, failed) => {
        resolve = answered;
        reject = failed;
      });
    })
  );
  const show = () =>
    render(<I18nProvider locale="en">{content()}</I18nProvider>);
  let shown = await show();
  return {
    wentTo: () => href,
    reload: async () => {
      await shown.unmount();
      href = null;
      shown = await show();
    },
    posts,
    gaveUp: () => signal?.aborted ?? false,
    answer: (result) => resolve?.(Response.json(result)),
    drop: () => reject?.(new Error('Failed to fetch')),
  };
}

/** `then` is how the walk says that what the event leaves to chance comes out. */
type Step = (
  at: OpenPage,
  given: WalkPath['given'],
  then: WalkPath['given']
) => unknown;
export type Steps = Readonly<Record<string, Step>>;

const alertdialog = () => page.getByRole('alertdialog');

/** The button that opened the dialog on the page. */
let opener: Locator | undefined;
/** Presses a button that asks before it does anything. */
export const ask = (named: string | RegExp | Locator) => async () => {
  opener =
    typeof named === 'string' || named instanceof RegExp
      ? button(named)
      : named;
  await pressOn(opener);
};

/** The step-up dialog, which Save opens for a security operation. */
const stepUp = () =>
  page.getByRole('dialog', { name: 'Approve this change', exact: true });
const isSecurity = () =>
  document.querySelector('[data-save-class="security"]') !== null;

const REFUSED = 'The admin API refused the operation (conflict).';
const LOST =
  'The console stopped answering, so the operation may have run or not. Reload the page to see where it stands.';
/** What the review says of the last save that did not run, or may have. */
let said = REFUSED;

/** What each event of a review is on the page. */
export const REVIEW_EVENTS: Steps = {
  SAVE: async () => {
    said = REFUSED;
    await userEvent.click(button('Save changes'));
    if (isSecurity()) await userEvent.click(button('Continue to approval'));
  },
  /** Cancel in the dialog, which gives the focus back to its opener, or Back to editing in the review. */
  CANCEL: async () => {
    if (alertdialog().query() === null) {
      await pressOn(button('Back to editing'));
      return;
    }
    await userEvent.click(
      alertdialog().getByRole('button', { name: 'Cancel', exact: true })
    );
    if (opener !== undefined) await expect.element(opener).toHaveFocus();
  },
  CONFIRM: () =>
    userEvent.click(
      alertdialog().getByRole('button', { name: /^(?!Cancel$|Close$)/ })
    ),
  'FAIL.notRun': (at) =>
    at.answer({ kind: 'refused', status: 409, code: 'conflict' }),
  'FAIL.refused': (at) =>
    at.answer({ kind: 'refused', status: 409, code: 'conflict' }),
  'FAIL.moved': async (at) => {
    at.answer({ kind: 'refused', status: 412, code: 'precondition_failed' });
    await expectOutOfDateFocused();
  },
  'FAIL.unanswered': (at) => {
    said = LOST;
    at.drop();
  },
  RELOAD: async (at) => {
    await userEvent.click(link('Load the page again'));
    // The page's own address: nothing of the change is in it.
    expect(at.wentTo()).toMatch(/^\/(users|groups)\/[\w-]+(\?tab=[\w-]+)?$/);
    await at.reload();
  },
};

/** No review is open. */
export const noReview = () =>
  expect.element(button('Save changes')).not.toBeInTheDocument();

/** The review waits for the answer: Back is disabled, and a step-up's dialog says that it runs. */
const running = async () => {
  if (isSecurity())
    await expect
      .element(stepUp().getByText('Filing the approval…'))
      .toBeVisible();
  // Behind the dialog the page is out of the accessibility tree.
  await expect
    .element(
      page.getByRole('button', { name: 'Back to editing', includeHidden: true })
    )
    .toBeDisabled();
};

/** What the page shows in each state of a review, and once the account moved under it. */
export const REVIEW_STATES: Steps = {
  confirming: async () => {
    await expect.element(alertdialog()).toBeVisible();
    expect(alertdialog().elements()).toHaveLength(1);
  },
  reviewing: async () => {
    await expectReviewFocused();
    await expect.element(button('Save changes')).toBeEnabled();
    await expect.element(button('Back to editing')).toBeEnabled();
    await expect
      .element(page.getByRole('table', { name: 'The changes this save makes' }))
      .toBeVisible();
    await expect.element(page.getByText(REFUSED)).not.toBeInTheDocument();
  },
  steppingUp: () => running(),
  saving: () => running(),
  sending: () => running(),
  /** A save that did not run, or may have, says so in its step-up's dialog; once that is closed, the review says it too. */
  notMade: async () => {
    if (isSecurity()) {
      await expect
        .element(stepUp().getByRole('alert').getByText(said))
        .toBeVisible();
      await userEvent.click(stepUp().getByRole('button', { name: 'Cancel' }));
      await expect.element(button('Save changes')).toHaveFocus();
    }
    await expect.element(page.getByRole('alert').getByText(said)).toBeVisible();
    await expect.element(button('Save changes')).toBeEnabled();
    await expect.element(button('Back to editing')).toBeEnabled();
  },
  accountMoved: async () => {
    await expect.element(link('Load the page again')).toBeVisible();
    await noReview();
  },
};

/** The states that wait for the console's answer. */
const CALLING = new Set([
  'previewing',
  'saving',
  'searchingFromPalette',
  'sending',
  'steppingUp',
]);

/** Takes the walk's events one by one, and holds the page to each state the graph passes. */
async function take(
  path: WalkPath,
  taken: readonly WalkEvent[],
  content: () => ReactElement,
  events: Steps,
  states: Steps
): Promise<OpenPage> {
  opener = undefined;
  const at = await open(content);
  const asked = taken.map((event) =>
    typeof event === 'string' ? { event, then: {} } : event
  );
  for (const [i, state] of path.states.entries()) {
    if (i > 0) {
      const [, event = ''] = path.transitions[i - 1]?.split('|') ?? [];
      const then = asked[0]?.event === event ? asked.shift()?.then : undefined;
      if (event !== 'always') {
        const does = events[event];
        if (does === undefined) throw new Error(`no step for ${event}`);
        await does(at, path.given, then ?? {});
      }
    }
    // A state with `always` alone is passed at once: the page never stands in it.
    if (path.transitions[i]?.split('|')[1] === 'always') continue;
    const shows = states[state];
    if (shows === undefined) throw new Error(`no check for ${state}`);
    await shows(at, path.given, {});
  }
  // The page calls the console where the graph does, and nowhere else.
  const calls = path.states.filter((state) => CALLING.has(state));
  expect(at.posts).toHaveLength(calls.length);
  return at;
}

/** One way through a flow: what the test's title says of it, where it starts, and where it ends. */
export interface Way {
  readonly what: string;
  /** The state it starts from, where another walk covers the way to it. */
  readonly from?: string;
  readonly given?: WalkPath['given'];
  readonly events: readonly WalkEvent[];
  readonly ends?: string;
}

/**
 * Walks each way through one flow of `graphs/flows/admin`, on the page `content` draws for its start.
 * A way ends in `left` unless it says otherwise. `states` adds to {@link REVIEW_STATES}.
 */
export function walkWays({
  flow,
  content,
  events,
  states,
  ways,
  answered,
}: {
  readonly flow: string;
  readonly content: (given: WalkPath['given']) => ReactElement;
  readonly events: Steps;
  readonly states: Steps;
  readonly ways: readonly Way[];
  /** What the page gave at the end, for ways to a state that says what it answers. */
  readonly answered?: (at: OpenPage) => unknown;
}): void {
  const { walk } = flowWalks(`admin/${flow}`, commands);
  it.each(ways)('$what', ({ from, given, events: taken, ends = 'left' }) =>
    walk({ from, given, events: taken, ends }, async (path) => {
      const drawn = content(path.given);
      const at = await take(path, taken, () => drawn, events, {
        ...REVIEW_STATES,
        ...states,
      });
      return answered?.(at) ?? { body: { outcome: ends } };
    })
  );
}

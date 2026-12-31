import { translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { PreviewResult, StepUpResult } from '../server/step-up';
import { expectReviewFocused, pressOn } from './review-focus';

/**
 * TEST SUPPORT: what the pages about clients share in a browser: a console whose functions the test
 * answers, and a change that is reviewed, then stepped up. What the console's server answers is proved
 * in Node.
 */

const en = translatorFor('en');

/** A body the page posted to one of the console's functions. */
export type Posted = Readonly<Record<string, unknown>> & {
  readonly action?: string;
  readonly operation?: string;
  readonly request?: {
    readonly path?: Readonly<Record<string, string>>;
    readonly headers?: Readonly<Record<string, string>>;
    readonly body?: unknown;
  };
};

export const button = (name: string) =>
  page.getByRole('button', { name, exact: true });
export const press = (name: string) => pressOn(button(name));
export const heading = (name: string) =>
  page.getByRole('heading', { name, exact: true });
/** What the whole page says. */
export const says = (text: string) =>
  expect.poll(() => document.body.textContent).toContain(text);
export const saysNot = (text: string) =>
  expect.poll(() => document.body.textContent).not.toContain(text);

/** Holds what the page posts, until the test answers it, and where it sends the browser. */
export function holdCalls() {
  const navigations = holdNavigations();
  const posted: Posted[] = [];
  let waiting:
    | {
        readonly answers: (response: Response) => void;
        readonly fails: (error: Error) => void;
      }
    | undefined;
  vi.stubGlobal(
    'fetch',
    vi.fn((_route: string, init?: RequestInit) => {
      posted.push(JSON.parse(String(init?.body)) as Posted);
      return new Promise<Response>((answers, fails) => {
        waiting = { answers, fails };
      });
    })
  );
  const settle = () => {
    if (waiting === undefined) throw new Error('nothing was posted');
    const call = waiting;
    waiting = undefined;
    return call;
  };
  return {
    posted,
    /** Where the page last sent the browser. */
    went: () => navigations.at(-1)?.url,
    /** Answers the call that waits. */
    answer: (result: StepUpResult | PreviewResult | object) =>
      settle().answers(Response.json(result)),
    /** The console stops answering the call that waits. */
    drop: () => settle().fails(new TypeError('Failed to fetch')),
  };
}

export type HeldCalls = ReturnType<typeof holdCalls>;

/** What each change shares: its review, the step-up, and why it did not run. */
export function changeSteps(open: () => HeldCalls) {
  const dialog = page.getByRole('dialog', {
    name: en.t('ui.step-up-dialog.title'),
  });
  const closeDialog = async () => {
    if (dialog.query() !== null)
      await userEvent.click(
        dialog.getByRole('button', { name: en.t('ui.step-up-dialog.cancel') })
      );
  };
  /** What the review says under its diff once the change did not run. */
  let reason = '';
  const answerSaying = (words: string, result: object) => {
    reason = words;
    open().answer(result);
  };
  const refuse = (status: number, code: string) =>
    answerSaying(en.t('admin.step-up.refused', { errorCode: code }), {
      kind: 'refused',
      status,
      code,
    });
  return {
    closeDialog,
    /** Answers the call that waits with `result`, for which the page says `words`. */
    answerSaying,
    refuse,
    /** What the page says of the last change that did not go on. */
    reason: () => reason,
    events: {
      SAVE: async () => {
        await closeDialog();
        await press(en.t('ui.diff-before-save.save'));
      },
      CANCEL: async () => {
        await closeDialog();
        await press(en.t('ui.diff-before-save.cancel'));
      },
      'FAIL.notRun': () => {
        reason = en.t('admin.step-up.closed', { reason: 'denied' });
        open().answer({ kind: 'closed', reason: 'denied' });
      },
      'FAIL.refused': () => refuse(409, 'conflict'),
      'FAIL.session': () => {
        reason = en.t('admin.step-up.signed-out');
        open().answer({ kind: 'signedOut' });
      },
      'FAIL.unanswered': () => {
        reason = en.t('admin.step-up.lost');
        open().drop();
      },
      NAVIGATE: () =>
        userEvent.click(
          page.getByRole('link', { name: en.t('admin.clients.back') })
        ),
    },
    states: {
      steppingUp: async () => {
        await expect.element(dialog).toBeVisible();
        const before = open().posted.length;
        await userEvent.click(
          dialog.getByRole('button', { name: en.t('ui.step-up-dialog.start') })
        );
        await expect.poll(() => open().posted.length).toBe(before + 1);
        expect(open().posted.at(-1)?.action).toBe('start');
        await expect
          .element(dialog.getByText(en.t('ui.step-up-dialog.pending')))
          .toBeVisible();
      },
      // The review stays with its diff, and says why the change did not run.
      notMade: async () => {
        await expect
          .poll(() => document.querySelector('[data-change]')?.textContent)
          .toContain(reason);
        expect(document.querySelector('[data-change] table')).not.toBeNull();
      },
      left: () => expect.poll(open().went).toBe('/clients'),
    },
    /** A change's review is open, and nothing of the change was sent. */
    reviews: async (name: string) => {
      await expect.element(dialog).not.toBeInTheDocument();
      await expect.element(heading(name)).toBeVisible();
      await expectReviewFocused();
      await expect
        .element(button(en.t('ui.diff-before-save.save')))
        .toBeEnabled();
    },
    /** No review is open. */
    noReview: async () => {
      await expect
        .poll(() => document.querySelector('[data-change]'))
        .toBeNull();
      await expect.element(dialog).not.toBeInTheDocument();
    },
  };
}

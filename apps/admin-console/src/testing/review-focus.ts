import { expect } from 'vitest';
import { type Locator, page, userEvent } from 'vitest/browser';

/**
 * TEST SUPPORT: the focus around the review of a change (#1846). Every walk that presses a button of a
 * page's own through {@link pressOn} is held to it on the way, whatever page it walks: the review takes
 * the focus when it opens, and Back to editing gives it back.
 */

/** The button the walk pressed last on the page itself: what opened the review that follows. */
let opener: Locator | undefined;

const BACK = 'Back to editing';
const SAVE = 'Save changes';
const HEADING = 'h1, h2, h3';

const focused = (selector: string) =>
  document.activeElement?.matches(selector) === true;

/** Whether the page shows the review of a change. */
export const reviewIsOpen = () =>
  document.querySelector('[data-change]') !== null;

/** The message that says the page is out of date has the focus. */
export const expectOutOfDateFocused = () =>
  expect.poll(() => focused('[data-out-of-date]')).toBe(true);

/** The review that is open has the focus, or what the admin pressed in it since. */
export const expectReviewFocused = () =>
  expect
    .poll(() => focused(':has(> [data-change]), [data-change] *'))
    .toBe(true);

/**
 * Leaves the review by Back to editing, and holds the page to where the focus goes: the button that
 * opened the review, or, where the page has it no more or keeps it disabled, the message that says why
 * or a heading. A page that took the button away may give the focus to an alert of its own.
 */
async function leaveReview(back: Locator): Promise<void> {
  await userEvent.click(back);
  await expect
    .poll(() => {
      if (reviewIsOpen()) return 'a review';
      const button = opener?.query();
      if (button?.matches(':enabled') === true)
        return document.activeElement === button
          ? 'given back'
          : `${document.activeElement?.outerHTML} in place of ${button.outerHTML}`;
      const own = button == null ? ', [role="alert"]' : '';
      return focused(`[data-out-of-date], ${HEADING}${own}`)
        ? 'given back'
        : document.activeElement?.outerHTML;
    })
    .toBe('given back');
}

/** Presses `button`, and holds the page to where the focus goes when that leaves a review. */
export async function pressOn(button: Locator): Promise<void> {
  await expect.element(button).toBeInTheDocument();
  const words = button.element().textContent;
  if (words === BACK) return leaveReview(button);
  const dialog = page.getByRole('dialog').query();
  const question = page.getByRole('alertdialog').query();
  if (words !== SAVE && dialog === null && question === null) opener = button;
  await userEvent.click(button);
}

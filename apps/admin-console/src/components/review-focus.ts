import { type RefObject, useEffect, useRef } from 'react';

/**
 * WHERE THE FOCUS GOES AROUND A REVIEW (#1846, ADR-020 §5, criterion 6): the review of a change
 * (`ChangeReview`) takes the focus when it opens, and gives it back when it closes, so a keyboard
 * or a screen reader goes on from where the review was opened and not from the top of the page.
 *
 * - Left with nothing saved: the control that opened it. A review may open some time after the
 *   press, once its preview is in, or from a dialog the press opened, and its control may be
 *   disabled or drawn again meanwhile; so the control is the last one pressed outside a dialog
 *   ({@link lastPress}), not the one that has the focus as the review opens.
 * - Where that control is gone or disabled: the heading of the section it was in.
 * - Closed by the page, whose data is out of date: the message that says so (`OutOfDateNotice`).
 * - After a save: the page's own words of it (`ChangeOutcome`), or the page it loads.
 *
 * Whatever took the focus for itself meanwhile keeps it, such as a form's first field in error.
 */

/** How a review ended: left by the admin, with its change saved, or closed by the page. */
export type ReviewEnd = 'left' | 'saved' | 'closed';

/** The mark of the message that says the page is out of date. */
const OUT_OF_DATE = '[data-out-of-date]';
const DIALOG = '[role="dialog"], [role="alertdialog"]';
/** What a section, a form or a list is named by: its heading, mostly. */
const LABELLED = '[aria-labelledby]';

/** A press of a control, with what finds it again once the page drew it anew. */
interface Press {
  readonly control: HTMLElement;
  readonly words: string;
  /** The labelled parts of the page around it, the nearest first. */
  readonly around: readonly Element[];
}

let lastPress: Press | null = null;

/** What names a control on the screen, or to a screen reader where that differs. */
const wordsOf = (control: Element) =>
  (control.getAttribute('aria-label') ?? control.textContent).trim();

function labelledAround(element: Element | null): Element[] {
  const around: Element[] = [];
  let part = element?.closest(LABELLED);
  while (part) {
    around.push(part);
    part = part.parentElement?.closest(LABELLED);
  }
  return around;
}

// Before the page's own handlers, which may disable the control or take it away. Enter in a field
// presses the form's button too, and Space a checkbox.
if (typeof window !== 'undefined') {
  window.addEventListener(
    'click',
    ({ target }) => {
      if (!(target instanceof Element)) return;
      const control = target.closest<HTMLElement>('button, input');
      if (control === null || control.closest(DIALOG) !== null) return;
      lastPress = {
        control,
        words: wordsOf(control),
        around: labelledAround(control),
      };
    },
    { capture: true }
  );
}

/**
 * Run `then` once the browser has drawn twice: a dialog that closes with the review gives the
 * focus back a frame after it is gone (React Aria), and a control the review held back is enabled
 * again by then.
 */
function afterFocusReturns(then: () => void): void {
  requestAnimationFrame(() => requestAnimationFrame(then));
}

/** Whether the focus is on nothing: on the page's body, or on a control that takes no input now. */
export function focusIsLost(): boolean {
  const { activeElement } = document;
  return (
    activeElement === null ||
    activeElement === document.body ||
    activeElement.matches(':disabled')
  );
}

/** Give `element` the focus, and say whether it took it: one gone, hidden or disabled does not. */
function takesFocus(element: HTMLElement | null | undefined): boolean {
  element?.focus();
  return element != null && document.activeElement === element;
}

/** The control pressed, or the one the page drew in its place: the only one there with its words. */
function openerNow(
  { control, words }: Press,
  within: Element | undefined
): HTMLElement | undefined {
  if (control.isConnected) return control;
  const again = [...(within?.querySelectorAll('button') ?? [])].filter(
    (button) => wordsOf(button) === words
  );
  return again.length === 1 ? again[0] : undefined;
}

/** The heading that names `part`, able to take the focus. */
function headingOf(part: Element): HTMLElement | undefined {
  const heading = part
    .getAttribute('aria-labelledby')
    ?.split(/\s+/)
    .map((id) => document.getElementById(id))
    .find((label) => label?.matches('h1, h2, h3, h4, h5, h6') === true);
  if (heading == null) return undefined;
  if (!heading.hasAttribute('tabindex')) heading.tabIndex = -1;
  return heading;
}

function giveBack(
  end: Exclude<ReviewEnd, 'saved'>,
  press: Press | null,
  around: readonly Element[]
): void {
  if (!focusIsLost()) return;
  const parts = around.filter((part) => part.isConnected);
  const opener = press === null ? undefined : openerNow(press, parts[0]);
  const notice = document.querySelector<HTMLElement>(OUT_OF_DATE);
  if (
    (end === 'left' ? [opener, notice] : [notice, opener]).some((element) =>
      takesFocus(element)
    )
  ) {
    return;
  }
  parts.some((part) => takesFocus(headingOf(part)));
}

/**
 * The focus of a review: the ref of the block around it, which takes the focus when the review of
 * `change` opens. When that review is gone, `end` says how it ended, and so who gets the focus.
 */
export function useReviewFocus(
  change: object,
  end: RefObject<ReviewEnd>
): RefObject<HTMLDivElement | null> {
  const block = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const press = lastPress;
    const around = [
      ...(press?.around ?? []),
      ...labelledAround(block.current?.parentElement ?? null),
    ];
    block.current?.focus();
    return () => {
      const ended = end.current;
      if (ended !== 'saved')
        afterFocusReturns(() => giveBack(ended, press, around));
    };
  }, [change, end]);
  return block;
}

/** The ref of a message that takes the focus when it appears, unless something of the page has it. */
export function useFocusWhenLost(): RefObject<HTMLDivElement | null> {
  const message = useRef<HTMLDivElement>(null);
  useEffect(
    () =>
      afterFocusReturns(() => {
        if (focusIsLost()) message.current?.focus();
      }),
    []
  );
  return message;
}

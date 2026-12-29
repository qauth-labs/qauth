import type { Page } from '@playwright/test';

import { rulesRun, runAxe, unallowedViolations } from './axe.js';
import { fail, openPage, settle } from './page.js';
import {
  type AllowlistEntry,
  entriesAt,
  loadAllowlist,
  staleEntries,
} from './registry.js';

/** The widths of the phone check, in CSS pixels (WCAG 1.4.10 reflows at 320). */
export const PHONE_WIDTHS = [360, 320] as const;

/** The browser's default text sizes (standard and monospace), and the doubled ones. */
const DEFAULT_FONT_SIZES = { standard: 16, fixed: 13 };
const DOUBLED_FONT_SIZES = { standard: 32, fixed: 26 };

export interface CheckPhoneOptions {
  /** The page's id; the allowlist's `target-size` entries for it apply. */
  id?: string;
  allowlist?: readonly AllowlistEntry[];
  /** Runs after the load, before the checks. */
  prepare?: (page: Page) => Promise<void>;
}

/**
 * Elements that stick out of the viewport sideways, and whether the page scrolls sideways. Runs
 * in the page. An element inside a container that clips or scrolls (a code block, a wide table)
 * is that container's business, unless the container sticks out itself; the root and `<body>`
 * do not count as such containers, so a page that hides its own overflow still fails.
 */
function horizontalOverflow(): {
  scrolls: boolean;
  width: number;
  offenders: string[];
} {
  const viewport = document.documentElement.clientWidth;
  const contained = (element: Element): boolean => {
    for (
      let parent = element.parentElement;
      parent;
      parent = parent.parentElement
    ) {
      if (parent === document.body || parent === document.documentElement)
        return false;
      const overflow = getComputedStyle(parent).overflowX;
      if (overflow !== 'visible') return true;
    }
    return false;
  };
  const describe = (element: Element): string => {
    const tag = element.tagName.toLowerCase();
    const text = ((element as HTMLElement).innerText ?? '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 50);
    const box = element.getBoundingClientRect();
    return `<${tag}>${text ? ` "${text}"` : ''} spans ${Math.round(box.left)}–${Math.round(box.right)} px`;
  };
  const sticksOut = new Set<Element>();
  for (const element of Array.from(document.body.querySelectorAll('*'))) {
    if (!element.checkVisibility({ checkVisibilityCSS: true })) continue;
    const box = element.getBoundingClientRect();
    // A 1-pixel box is visually hidden text for screen readers, placed off the edge on purpose.
    if (box.width <= 1 || box.height <= 1) continue;
    if (box.right <= viewport + 0.5 && box.left >= -0.5) continue;
    if (contained(element)) continue;
    sticksOut.add(element);
  }
  // Name what pushes the page wide (a long word, a fixed width, a table's columns), not each
  // ancestor of it, nor a block that is wide only because its parent is.
  const stretched = (element: Element): boolean => {
    const parent = element.parentElement;
    if (!parent) return false;
    const style = getComputedStyle(parent);
    const inner = parent.getBoundingClientRect();
    const left =
      inner.left +
      parseFloat(style.borderLeftWidth) +
      parseFloat(style.paddingLeft);
    const right =
      inner.right -
      parseFloat(style.borderRightWidth) -
      parseFloat(style.paddingRight);
    const box = element.getBoundingClientRect();
    return Math.abs(box.left - left) <= 1 && Math.abs(box.right - right) <= 1;
  };
  const leaves = Array.from(sticksOut).filter(
    (element) =>
      !Array.from(element.children).some((child) => sticksOut.has(child))
  );
  const pushing = leaves.filter((element) => !stretched(element));
  // When one element widens its whole column, every block in the column sticks out with it. The
  // cause is an element that keeps its width when its parent has none (a fixed width, a long
  // word, a table's columns): squeeze each one's parent to zero width (through the CSSOM, which a
  // page's style-src policy allows) and keep the deepest whose width, from where it stood, still
  // passes the viewport. A block that is wide only because its parent is shrinks to nothing.
  const width = document.documentElement.scrollWidth;
  const causes =
    width > viewport
      ? Array.from(sticksOut).filter((element) => {
          const parent = element.parentElement;
          if (!parent) return false;
          const { left } = element.getBoundingClientRect();
          const { style } = parent;
          const value = style.getPropertyValue('max-width');
          const priority = style.getPropertyPriority('max-width');
          style.setProperty('max-width', '0px', 'important');
          const needs = Math.max(
            element.getBoundingClientRect().width,
            element.scrollWidth
          );
          if (value) style.setProperty('max-width', value, priority);
          else style.removeProperty('max-width');
          return left < -0.5 || left + needs > viewport + 0.5;
        })
      : [];
  const deepest = causes.filter(
    (element) =>
      !causes.some((other) => other !== element && element.contains(other))
  );
  const named =
    deepest.length > 0 ? deepest : pushing.length > 0 ? pushing : leaves;
  return {
    scrolls: width > viewport,
    width,
    offenders: named.slice(0, 10).map(describe),
  };
}

/**
 * Text the page cuts off: an element that clips its overflow (`overflow: hidden` or `clip`, an
 * ellipsis, a line clamp) while its content is larger than its box, or that sticks out of a page
 * that cannot scroll sideways. Visually hidden text for screen readers (a 1-pixel clipped box)
 * is meant to be cut and does not count. Runs in the page.
 */
function clippedText(): { rootSize: number; clipped: string[] } {
  const clipped: string[] = [];
  const clips = (value: string) => value === 'hidden' || value === 'clip';
  const root = getComputedStyle(document.documentElement);
  const body = getComputedStyle(document.body);
  const pageScrolls = !clips(root.overflowX) && !clips(body.overflowX);
  const viewport = document.documentElement.clientWidth;
  for (const element of Array.from(
    document.body.querySelectorAll<HTMLElement>('*')
  )) {
    if (!element.checkVisibility({ checkVisibilityCSS: true })) continue;
    const text = (element.innerText ?? '').replace(/\s+/g, ' ').trim();
    if (text === '') continue;
    const style = getComputedStyle(element);
    const box = element.getBoundingClientRect();
    if (box.width <= 1 || box.height <= 1) continue;
    const name = `<${element.tagName.toLowerCase()}> "${text.slice(0, 50)}"`;
    if (
      clips(style.overflowX) &&
      element.scrollWidth > element.clientWidth + 1
    ) {
      clipped.push(
        `${name} is cut off sideways (${element.scrollWidth} px in ${element.clientWidth} px)`
      );
    } else if (
      clips(style.overflowY) &&
      element.scrollHeight > element.clientHeight + 1
    ) {
      clipped.push(
        `${name} is cut off below (${element.scrollHeight} px in ${element.clientHeight} px)`
      );
    } else if (
      !pageScrolls &&
      (box.right > viewport + 0.5 || box.left < -0.5)
    ) {
      clipped.push(`${name} runs off a page that cannot scroll sideways`);
    }
  }
  return { rootSize: parseFloat(root.fontSize), clipped };
}

/**
 * The phone check (ADR-020 §5, criterion 7), at one width:
 *
 * - no horizontal scroll and nothing sticking out of the viewport (WCAG 1.4.10, reflow);
 * - every target at least 24 by 24 CSS pixels, or spaced as WCAG 2.5.8 allows (axe-core's
 *   `target-size` rule, which knows the criterion's exceptions);
 * - at 200% text size, set the way a user sets it (the browser's default font size doubled), the
 *   text grows and nothing cuts it off (WCAG 1.4.4). Sideways scrolling is not counted there: at
 *   twice the text on a phone, a long word may need it, and 1.4.4 asks only that nothing is lost.
 */
export async function checkPhone(
  page: Page,
  url: string,
  width: number,
  options: CheckPhoneOptions = {}
): Promise<void> {
  const allowlist = entriesAt(options.allowlist ?? loadAllowlist(), width);
  const problems: string[] = [];
  await page.setViewportSize({ width, height: 800 });
  await openPage(page, url);
  await options.prepare?.(page);

  const overflow = await page.evaluate(horizontalOverflow);
  if (overflow.scrolls) {
    problems.push(
      `the page scrolls sideways: it is ${overflow.width} px wide at ${width} px`
    );
  }
  for (const offender of overflow.offenders)
    problems.push(`${offender}, past the ${width} px viewport`);

  const used = new Set<AllowlistEntry>();
  const results = await runAxe(page, ['target-size']);
  problems.push(
    ...unallowedViolations(results, `${width} px`, options.id, allowlist, used)
  );
  if (options.id) {
    for (const entry of staleEntries(
      allowlist,
      options.id,
      rulesRun(results),
      used
    )) {
      problems.push(
        `a11y-allowlist.json allows ${entry.rule}, which no longer fails here at ${width} px`
      );
    }
  }

  const session = await page.context().newCDPSession(page);
  try {
    await session.send('Page.setFontSizes', { fontSizes: DOUBLED_FONT_SIZES });
    await settle(page);
    const text = await page.evaluate(clippedText);
    if (text.rootSize < DOUBLED_FONT_SIZES.standard) {
      problems.push(
        `the text does not follow the browser's text size: the root font size is ${text.rootSize} px at 200%`
      );
    }
    for (const line of text.clipped) problems.push(`at 200% text, ${line}`);
  } finally {
    await session.send('Page.setFontSizes', { fontSizes: DEFAULT_FONT_SIZES });
    await session.detach();
  }
  fail(`Phone check of ${options.id ?? url} at ${width} px failed:`, problems);
}

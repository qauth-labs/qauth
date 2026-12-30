import type { Page } from '@playwright/test';

import { type ColorScheme, fail, openPage, settle } from './page.js';

/** A rectangle in document coordinates. */
interface Region {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** An element keyboard users must be able to reach, as the page reported it. */
interface Candidate {
  index: number;
  /** Elements one Tab stop stands for share a group: a radio group, a tab list, a listbox. */
  group: string;
  description: string;
  region: Region;
  /** Inside `staticFocusRing`: drawn as focused all the time, so focus visibility is not judged. */
  staticRing: boolean;
}

interface Stop {
  /** The focused element's index among the candidates; -1 for any other element. */
  index: number;
  description: string;
  /** Focus left the page (to the browser's own controls). */
  left: boolean;
  /** A native date or time field: the browser gives each of its parts a Tab stop of its own. */
  segmented: boolean;
}

/**
 * The most Tab stops one native date or time field takes: a `datetime-local` field's month, day,
 * year, hour, minute, day period and picker button. Focus that stays on one for longer is trapped.
 */
const MAX_SEGMENT_STOPS = 7;

export interface CheckKeyboardOptions {
  /** The page's id, for messages. */
  id?: string;
  scheme?: ColorScheme;
  /** The app's `staticFocusRing` selector (pages.json). */
  staticFocusRing?: string;
  /** Runs after the load, before the first Tab. */
  prepare?: (page: Page) => Promise<void>;
}

/**
 * Marks every element a keyboard user must be able to reach and returns them. Runs in the page.
 *
 * A candidate is rendered, not disabled, not inert and not hidden from assistive technology
 * (`aria-hidden`), and is either in the sequential focus order (`tabIndex >= 0`) or has an
 * interactive ARIA role, which promises keyboard use whether or not the author made it
 * focusable. Items of a composite widget (tabs, listbox options, menu items, a radio group) take
 * one Tab stop together, so their group counts as reached when any one of them is; the options of
 * a listbox a field drives with `aria-activedescendant` take that field's.
 */
function collectCandidates(staticFocusRing: string | null): Candidate[] {
  const INTERACTIVE_ROLES = new Set([
    'button',
    'checkbox',
    'combobox',
    'gridcell',
    'link',
    'menuitem',
    'menuitemcheckbox',
    'menuitemradio',
    'option',
    'radio',
    'scrollbar',
    'searchbox',
    'slider',
    'spinbutton',
    'switch',
    'tab',
    'textbox',
    'treeitem',
  ]);
  const COMPOSITE_ROLES = new Set([
    'grid',
    'listbox',
    'menu',
    'menubar',
    'radiogroup',
    'tablist',
    'toolbar',
    'tree',
    'treegrid',
  ]);
  const NATIVE =
    'a[href], area[href], button, input:not([type="hidden"]), select, textarea, summary, ' +
    'iframe, audio[controls], video[controls], [contenteditable]:not([contenteditable="false"])';

  const describe = (element: Element): string => {
    const tag = element.tagName.toLowerCase();
    const role = element.getAttribute('role');
    const name = (
      element.getAttribute('aria-label') ??
      (element as HTMLElement).innerText ??
      element.getAttribute('title') ??
      ''
    )
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 60);
    const labelled = (element as HTMLInputElement).labels?.[0]?.innerText
      ?.trim()
      .slice(0, 60);
    return `<${tag}${role ? ` role="${role}"` : ''}>${name ? ` "${name}"` : ''}${
      !name && labelled ? ` labelled "${labelled}"` : ''
    }`;
  };

  const regionOf = (element: HTMLElement): Region => {
    let box = element.getBoundingClientRect();
    // A control whose real input is visually hidden (a checkbox drawn by its label) shows its
    // focus on the label or the box around it.
    if (box.width < 4 || box.height < 4) {
      const stand =
        (element as HTMLInputElement).labels?.[0] ??
        element.closest('label') ??
        element.parentElement;
      if (stand) box = stand.getBoundingClientRect();
    }
    const margin = 8;
    return {
      x: Math.max(0, Math.floor(box.left + window.scrollX - margin)),
      y: Math.max(0, Math.floor(box.top + window.scrollY - margin)),
      width: Math.ceil(box.width + 2 * margin),
      height: Math.ceil(box.height + 2 * margin),
    };
  };

  // A modal <dialog> blocks the rest of the page as `inert` does, with no attribute to show it.
  const modal = document.querySelector('dialog:modal');
  const elements = Array.from(
    document.querySelectorAll<HTMLElement>(`${NATIVE}, [tabindex], [role]`)
  ).filter((element) => {
    if (element.closest('[inert], [aria-hidden="true"]')) return false;
    if (modal && !modal.contains(element)) return false;
    if (!element.checkVisibility({ checkVisibilityCSS: true })) return false;
    if (
      element.matches(':disabled') ||
      element.getAttribute('aria-disabled') === 'true'
    ) {
      return false;
    }
    // A native control is one whatever its tabindex: `tabindex="-1"` takes it out of the tab
    // order, which is the fault this check is for (a composite widget's roving tabindex is
    // grouped below, so one member reached is enough). One drawn in a 1-pixel box is for screen
    // readers alone, which reach it by their own navigation (React Aria's DismissButton).
    if (element.matches(NATIVE) && element.tabIndex < 0) {
      const box = element.getBoundingClientRect();
      if (box.width <= 1 || box.height <= 1) return false;
    }
    const role = element.getAttribute('role');
    const focusable =
      element.matches(NATIVE) ||
      (element.tabIndex >= 0 && element.hasAttribute('tabindex'));
    return focusable || (role !== null && INTERACTIVE_ROLES.has(role));
  });
  (
    window as unknown as { __uiChecksCandidates: Element[] }
  ).__uiChecksCandidates = elements;

  const containers: Element[] = [];
  return elements.map((element, index) => {
    let group = `#${index}`;
    if (
      element instanceof HTMLInputElement &&
      element.type === 'radio' &&
      element.name
    ) {
      group = `radio:${element.form?.id ?? ''}:${element.name}`;
    } else {
      let parent = element.parentElement;
      while (
        parent &&
        !COMPOSITE_ROLES.has(parent.getAttribute('role') ?? '')
      ) {
        parent = parent.parentElement;
      }
      // A listbox a text field controls (`aria-controls`), which keeps the focus while the arrow
      // keys move through the options (`aria-activedescendant`: the ARIA combobox pattern, React
      // Aria's Autocomplete), is reached from that field: its options share the field's Tab stop.
      const controller =
        parent && parent.id !== ''
          ? elements.find(
              (candidate) =>
                candidate !== element &&
                (candidate.getAttribute('aria-controls') ?? '')
                  .split(/\s+/)
                  .includes(parent.id) &&
                candidate.matches(
                  'input, [role="combobox"], [role="searchbox"], [role="textbox"]'
                )
            )
          : undefined;
      if (controller !== undefined) {
        group = `#${elements.indexOf(controller)}`;
      } else if (parent) {
        if (!containers.includes(parent)) containers.push(parent);
        group = `composite:${containers.indexOf(parent)}`;
      }
    }
    return {
      index,
      group,
      description: describe(element),
      region: regionOf(element),
      staticRing:
        staticFocusRing !== null && element.closest(staticFocusRing) !== null,
    };
  });
}

/** The focused element. Runs in the page. */
function focusedStop(): Stop {
  let active = document.activeElement;
  while (active?.shadowRoot?.activeElement)
    active = active.shadowRoot.activeElement;
  if (
    !active ||
    active === document.body ||
    active === document.documentElement
  ) {
    return { index: -1, description: 'the page', left: true, segmented: false };
  }
  const candidates = (window as unknown as { __uiChecksCandidates: Element[] })
    .__uiChecksCandidates;
  const tag = active.tagName.toLowerCase();
  const name = (
    active.getAttribute('aria-label') ??
    (active as HTMLElement).innerText ??
    ''
  )
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 60);
  return {
    index: candidates.indexOf(active),
    description: `<${tag}> "${name}"`,
    left: false,
    segmented: active.matches(
      'input:is([type="date"], [type="datetime-local"], [type="month"], [type="time"], [type="week"])'
    ),
  };
}

/**
 * The keyboard check (ADR-020 §5, criterion 6; WCAG 2.1.1, 2.1.2 and 2.4.7). It tabs through the
 * page from the top and fails when:
 *
 * - an element a keyboard user must reach (see `collectCandidates`) is never focused;
 * - focus is not visible: the pixels around the focused element are the same as before any
 *   element had focus, so neither a ring nor any other change shows where focus is;
 * - focus is trapped: a Tab leaves it where it was (but for the parts of a native date or time
 *   field, which each take one, up to `MAX_SEGMENT_STOPS`), or it circles through part of the page and
 *   never reaches the rest. Circling through every candidate is no trap: a modal dialog keeps
 *   focus inside itself and hides the page behind it.
 */
export async function checkKeyboard(
  page: Page,
  url: string,
  options: CheckKeyboardOptions = {}
): Promise<void> {
  await openPage(page, url, options.scheme);
  await options.prepare?.(page);
  const candidates = await page.evaluate(
    collectCandidates,
    options.staticFocusRing ?? null
  );
  const shot = (region: Region) =>
    page.screenshot({
      clip: region,
      fullPage: true,
      animations: 'disabled',
      caret: 'hide',
    });

  // An element the page focused itself (a dialog's first control) would show its focus in the
  // shots below. Blur it first, so every element is judged against how it looks without focus;
  // it gets focus back before the first Tab, so the walk starts where a user starts. A focus
  // scope that puts focus straight back on a blur (React Aria's contained dialogs) keeps it: that
  // element then counts as reached, and its focus is not judged.
  const initial = await page.evaluate(focusedStop);
  const startsOnCandidate = !initial.left && initial.index !== -1;
  // A page that focuses a region of its own first (a drawer or a notice with tabindex="-1", out
  // of the tab order) also starts the walk part way down.
  const startsPartWay = !initial.left;
  let refocus = false;
  if (startsOnCandidate) {
    await page.evaluate(() =>
      (document.activeElement as HTMLElement | null)?.blur()
    );
    await settle(page);
    const afterBlur = await page.evaluate(focusedStop);
    refocus = afterBlur.left || afterBlur.index !== initial.index;
  }

  // What each candidate looks like before any element has focus.
  const before = new Map<number, Buffer>();
  for (const candidate of candidates) {
    if (!candidate.staticRing)
      before.set(candidate.index, await shot(candidate.region));
  }

  const problems: string[] = [];
  const reached = new Set<string>();
  const visited = new Set<number>();
  const first = startsOnCandidate ? candidates[initial.index] : undefined;
  if (first !== undefined) {
    reached.add(first.group);
    visited.add(first.index);
    if (refocus) {
      await page.evaluate((index) => {
        const elements = (
          window as unknown as { __uiChecksCandidates: HTMLElement[] }
        ).__uiChecksCandidates;
        elements[index]?.focus();
      }, initial.index);
      await settle(page);
      if (
        !first.staticRing &&
        (await shot(first.region)).equals(before.get(first.index) as Buffer)
      ) {
        problems.push(
          `focus is not visible on ${first.description}: nothing changes when it has focus`
        );
      }
    }
  }
  const maxTabs = candidates.length * 2 + 10;
  let previous: Stop | undefined;
  /** Tab stops taken so far inside the focused date or time field. */
  let segments = 1;
  let ended = false;
  let wrapped = false;
  for (let tab = 0; tab < maxTabs; tab++) {
    await page.keyboard.press('Tab');
    const stop = await page.evaluate(focusedStop);
    if (stop.left) {
      // A walk that started on the page's own first focus began part way down: Tab on from the
      // end, as a user would, to reach the controls above it.
      if (startsPartWay && !wrapped) {
        wrapped = true;
        previous = undefined;
        continue;
      }
      ended = true;
      break;
    }
    if (
      previous &&
      stop.index === previous.index &&
      stop.description === previous.description
    ) {
      if (stop.segmented && segments < MAX_SEGMENT_STOPS) {
        segments++;
        // The parts of one field are one element's stops: they do not count towards the walk's.
        tab--;
        continue;
      }
      problems.push(`focus is trapped: Tab leaves it on ${stop.description}`);
      ended = true;
      break;
    }
    previous = stop;
    segments = 1;
    if (stop.index === -1) continue;
    if (visited.has(stop.index)) {
      // Focus came round again: every candidate must have been on the way.
      ended = true;
      break;
    }
    visited.add(stop.index);
    const candidate = candidates[stop.index];
    if (candidate === undefined)
      throw new Error(`No candidate has the index ${stop.index}`);
    reached.add(candidate.group);
    if (candidate.staticRing) continue;
    const now = await shot(candidate.region);
    if (now.equals(before.get(candidate.index) as Buffer)) {
      problems.push(
        `focus is not visible on ${candidate.description}: nothing changes when it has focus`
      );
    }
  }
  if (!ended)
    problems.push(
      `focus never leaves the page after ${maxTabs} presses of Tab`
    );

  const unreached = candidates.filter(
    (candidate) => !reached.has(candidate.group)
  );
  const seenGroups = new Set<string>();
  for (const candidate of unreached) {
    if (seenGroups.has(candidate.group)) continue;
    seenGroups.add(candidate.group);
    problems.push(`${candidate.description} cannot be reached with Tab`);
  }
  fail(`Keyboard check of ${options.id ?? url} failed:`, problems);
}

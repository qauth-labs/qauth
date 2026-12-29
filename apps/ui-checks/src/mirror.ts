import type { Page } from '@playwright/test';

import { fail, openPage } from './page.js';

/** How far, in CSS pixels, an edge may be from its mirror image: rounding, not a wrong side. */
const TOLERANCE = 1;

export interface CheckMirrorOptions {
  /** The page's id, for messages. */
  id?: string;
}

/**
 * Lays the page out right to left and names what is not where its mirror image is. Runs in the
 * page, in one go, so nothing the page's own scripts do comes between the two layouts.
 *
 * It compares each block, flex item, grid item, table cell and positioned element, and each line
 * of a text that is alone in its element. Not compared: an element in a line of text and what it
 * holds, such as the icon of a button in a sentence, whose place follows from the words around it
 * (English words keep their order right to left); the inside of an SVG, a picture that does not
 * mirror; and an element with a `dir` of its own, or inside one. One edge in its place is enough:
 * the width of a line may change by a pixel or two, as a full stop moves to the other end of it.
 */
function wrongSides(tolerance: number): string[] {
  interface Span {
    left: number;
    right: number;
  }
  const root = document.documentElement;
  const displayOf = (element: Element) => getComputedStyle(element).display;
  /** Whether the element stands in a line of text: words beside it decide where it is. */
  const besideText = (element: Element): boolean => {
    const { display, position } = getComputedStyle(element);
    // An absolutely positioned element too: without an offset it stays where its text put it.
    if (!display.startsWith('inline') && position !== 'absolute') return false;
    return Array.from(element.parentElement?.childNodes ?? []).some(
      (node) =>
        node !== element &&
        node.textContent?.trim() !== '' &&
        (node instanceof Text ||
          (node instanceof Element && displayOf(node) === 'inline'))
    );
  };
  const known = new Map<Element, boolean>();
  /** Whether it, or an element around it, stands in a line of text. */
  const inText = (element: Element | null): boolean => {
    if (element === null || element === document.body) return false;
    const found =
      known.get(element) ??
      (besideText(element) || inText(element.parentElement));
    known.set(element, found);
    return found;
  };
  const placed = Array.from(document.body.querySelectorAll('*')).filter(
    (element) => {
      const display = displayOf(element);
      return (
        element.checkVisibility() &&
        !display.startsWith('inline') &&
        display !== 'contents' &&
        !inText(element) &&
        !element.parentElement?.closest('svg') &&
        (element.closest('[dir]') ?? root) === root
      );
    }
  );

  /** The lines of the element's text, when it holds nothing else; none otherwise. */
  const linesOf = (element: Element): Span[] => {
    const nodes = Array.from(element.childNodes).filter(
      (node) => !(node instanceof Text && node.data.trim() === '')
    );
    if (nodes.length !== 1 || !(nodes[0] instanceof Text)) return [];
    const range = document.createRange();
    range.selectNodeContents(nodes[0]);
    const lines: (Span & { top: number; bottom: number })[] = [];
    // A line is one rectangle per run of a direction: its words, and the full stop after them.
    for (const run of Array.from(range.getClientRects())) {
      const middle = (run.top + run.bottom) / 2;
      const line = lines.find(
        ({ top, bottom }) => top < middle && middle < bottom
      );
      if (line === undefined)
        lines.push(run.toJSON() as Span & { top: number; bottom: number });
      else {
        line.left = Math.min(line.left, run.left);
        line.right = Math.max(line.right, run.right);
      }
    }
    return lines;
  };
  const layOut = () => ({
    width: root.clientWidth,
    boxes: placed.map((element) => {
      const { left, right } = element.getBoundingClientRect();
      return { box: { left, right }, lines: linesOf(element) };
    }),
  });

  const written = root.getAttribute('dir');
  root.setAttribute('dir', 'ltr');
  const ltr = layOut();
  root.setAttribute('dir', 'rtl');
  const rtl = layOut();
  if (written === null) root.removeAttribute('dir');
  else root.setAttribute('dir', written);

  /** What is wrong with `after`, or undefined where it is the mirror image of `before`. */
  const fault = (before: Span, after: Span | undefined): string | undefined => {
    // Text for screen readers alone, in a box of one pixel, is on no side.
    if (after === undefined || before.right - before.left <= 1)
      return undefined;
    const left = rtl.width - before.right;
    const right = rtl.width - before.left;
    if (
      Math.abs(after.left - left) <= tolerance ||
      Math.abs(after.right - right) <= tolerance
    ) {
      return undefined;
    }
    const span = (a: number, b: number) =>
      `${Math.round(a)}–${Math.round(b)} px`;
    return `spans ${span(after.left, after.right)} right to left, and its mirror image ${span(left, right)}`;
  };

  const faulty = new Set<Element>();
  const faults: string[] = [];
  placed.forEach((element, index) => {
    const before = ltr.boxes[index];
    const after = rtl.boxes[index];
    if (before === undefined || after === undefined) {
      throw new Error(
        `The page has no box for element ${index} in both directions`
      );
    }
    const text = (element.textContent ?? '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 50);
    const name = `<${element.tagName.toLowerCase()}>${text ? ` "${text}"` : ''}`;
    const box = fault(before.box, after.box);
    const line = before.lines
      .map((span, at) => fault(span, after.lines[at]))
      .find((found) => found !== undefined);
    if (box === undefined && line === undefined) return;
    faulty.add(element);
    // What a box on the wrong side holds is on the wrong side with it: name the box alone.
    for (let up = element.parentElement; up; up = up.parentElement)
      if (faulty.has(up)) return;
    faults.push(
      box === undefined ? `a line of ${name} ${line}` : `${name} ${box}`
    );
  });
  return faults.slice(0, 10);
}

/**
 * The mirror check (#1559): in a right-to-left language the page is the mirror image of itself,
 * so nothing keeps its side because a style names the left or the right. The page keeps its own
 * text and is laid out with `dir="rtl"` on `<html>`, as its `dir` says for Arabic or Hebrew.
 */
export async function checkMirror(
  page: Page,
  url: string,
  options: CheckMirrorOptions = {}
): Promise<void> {
  await openPage(page, url);
  fail(
    `Mirror check of ${options.id ?? url} failed:`,
    await page.evaluate(wrongSides, TOLERANCE)
  );
}

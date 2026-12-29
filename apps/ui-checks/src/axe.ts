import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import type { AxeResults, NodeResult, Result } from 'axe-core';

import { COLOR_SCHEMES, type ColorScheme, fail, openPage } from './page.js';
import {
  type AllowlistEntry,
  applyAllowlist,
  entriesAt,
  loadAllowlist,
  type RuleFinding,
  staleEntries,
} from './registry.js';

/**
 * The axe tags the scan runs: WCAG 2.0, 2.1 and 2.2 at levels A and AA. axe has no `wcag22a`
 * tag; the A-level criteria 2.2 added have no automated rule.
 */
export const WCAG_TAGS = [
  'wcag2a',
  'wcag2aa',
  'wcag21a',
  'wcag21aa',
  'wcag22aa',
] as const;

export interface CheckPageOptions {
  /**
   * The page's id (`PageTarget.id`, such as `ui/dialog/alertdialog`). The allowlist's entries
   * for it apply, and an entry that covers nothing fails. Without it no entry applies.
   */
  id?: string;
  /** The known exceptions; `a11y-allowlist.json` when left out. */
  allowlist?: readonly AllowlistEntry[];
  /** The colour schemes to scan in, one page load each; light and dark when left out. */
  schemes?: readonly ColorScheme[];
  /**
   * Runs after each load and before the scan, to bring the page into the state to check: open a
   * menu, submit a form.
   */
  prepare?: (page: Page) => Promise<void>;
}

/** Selector of an element axe flags, its parts (frames, shadow roots) joined with a space. */
export function selectorOf(node: NodeResult): string {
  return node.target
    .map((part) => (Array.isArray(part) ? part.join(' ') : String(part)))
    .join(' ');
}

/**
 * Runs axe on the page as it stands. `rules` narrows it to those rules; else the WCAG tags.
 *
 * Legacy mode runs `axe.run` in the page and its same-origin frames. The default mode merges the
 * frames' results in a blank page it opens for each scan, which costs seconds per scan and is
 * there only for cross-origin frames, which the proxy's policy does not let QAuth's pages load.
 */
export async function runAxe(
  page: Page,
  rules?: readonly string[]
): Promise<AxeResults> {
  const builder = new AxeBuilder({ page }).setLegacyMode();
  return (
    rules ? builder.withRules([...rules]) : builder.withTags([...WCAG_TAGS])
  ).analyze();
}

/** Every rule axe evaluated, whatever its outcome. */
export function rulesRun(results: AxeResults): Set<string> {
  return new Set(
    [
      results.passes,
      results.violations,
      results.incomplete,
      results.inapplicable,
    ].flatMap((list) => list.map((rule) => rule.id))
  );
}

/**
 * The violations the allowlist leaves, one line each: the rule, its impact and help, and the
 * element with axe's summary of what fails.
 */
export function unallowedViolations(
  results: AxeResults,
  label: string,
  id: string | undefined,
  allowlist: readonly AllowlistEntry[],
  used: Set<AllowlistEntry>
): string[] {
  const findings: RuleFinding[] = results.violations.map((rule) => ({
    rule: rule.id,
    targets: rule.nodes.map(selectorOf),
  }));
  const remaining = id
    ? applyAllowlist(findings, allowlist, id, used)
    : findings;
  return remaining.flatMap((finding) => {
    const rule = results.violations.find(
      (candidate) => candidate.id === finding.rule
    ) as Result;
    return rule.nodes
      .filter((node) => finding.targets.includes(selectorOf(node)))
      .map(
        (node) =>
          `[${label}] ${rule.id} (${rule.impact ?? 'no impact'}): ${rule.help} — ${selectorOf(node)}: ` +
          `${(node.failureSummary ?? '').replace(/\s+/g, ' ').trim()} (${rule.helpUrl})`
      );
  });
}

/**
 * The accessibility scan (ADR-020 §5, criterion 6): loads `url` once in each colour scheme and
 * runs axe-core's WCAG 2.2 A and AA rules (`WCAG_TAGS`). Any violation the allowlist does not
 * cover fails, and so does an allowlist entry for this page that covered nothing.
 *
 * Automated rules find only part of WCAG 2.2 AA: this is the floor, not proof. A screen still
 * needs a pass by hand with the keyboard and a screen reader.
 */
export async function checkPage(
  page: Page,
  url: string,
  options: CheckPageOptions = {}
): Promise<void> {
  const allowlist = entriesAt(options.allowlist ?? loadAllowlist(), undefined);
  const used = new Set<AllowlistEntry>();
  const run = new Set<string>();
  const problems: string[] = [];
  for (const scheme of options.schemes ?? COLOR_SCHEMES) {
    await openPage(page, url, scheme);
    await options.prepare?.(page);
    const results = await runAxe(page);
    for (const rule of rulesRun(results)) run.add(rule);
    problems.push(
      ...unallowedViolations(results, scheme, options.id, allowlist, used)
    );
  }
  if (options.id) {
    for (const entry of staleEntries(allowlist, options.id, run, used)) {
      problems.push(
        `a11y-allowlist.json allows ${entry.rule}${entry.target ? ` on ${entry.target}` : ''}, ` +
          'which no longer fails here: remove the entry'
      );
    }
  }
  fail(`Accessibility scan of ${options.id ?? url} failed:`, problems);
}

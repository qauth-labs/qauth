import { expect, type Page, test as base } from '@playwright/test';

import { type CsrfField, type Flow, type FlowStep, loadCsrfField } from './ceremony.js';
import { fail } from './page.js';
import { checkForms, foreignRequests, readInlineCode, RequestLog } from './page-code.js';

/** How long a submit may take to bring the next page; a click that posts nothing fails sooner. */
const SUBMIT_TIMEOUT = 15_000;

/**
 * A page in a browser context with JavaScript off (ADR-020 §5 criterion 5): what a password,
 * TOTP or email-code step must work in. `visit` opens one page and checks it; `run` drives a
 * declared flow (`flows/*.json`) and checks every page it reaches on the app's origin.
 *
 * The context also bypasses the page's Content-Security-Policy, so a request to another origin
 * that the proxy's policy would refuse is made, and seen, here rather than in production.
 */
export class NoJs {
  readonly page: Page;
  readonly log: RequestLog;
  private readonly csrf: CsrfField;

  constructor(page: Page, csrf: CsrfField) {
    this.page = page;
    this.csrf = csrf;
    this.log = new RequestLog(page);
  }

  /**
   * Opens `url` with JavaScript off and checks the page: it answers 2xx and shows a level-one
   * heading, every form posts to the origin with its step's CSRF input, it requests nothing
   * from another origin and holds no inline script.
   */
  async visit(url: string, id = url): Promise<void> {
    const from = this.log.count;
    await this.open(url);
    fail(
      `No-JavaScript check of ${id} (${this.page.url()}) failed:`,
      await this.problems(from, new URL(url).origin)
    );
  }

  /**
   * Runs `flow` on the app at `origin`, step by step, with JavaScript off. After each step that
   * loads a page (`goto`, `submit`), that page is checked as `visit` checks one, and the flow
   * stops at the first page that fails. A page on another origin, such as the client's
   * redirect URI, is not a ceremony page and is not checked.
   */
  async run(flow: Flow, origin: string): Promise<void> {
    for (const [index, step] of flow.steps.entries()) {
      const at = `flows/${flow.name}.json, step ${index + 1} (${describe(step)})`;
      const from = this.log.count;
      if ('goto' in step) {
        await this.open(new URL(step.goto, origin).href);
      } else if ('fill' in step) {
        await this.page.getByLabel(step.fill.label, { exact: true }).fill(step.fill.value);
        continue;
      } else if ('submit' in step) {
        await this.submit(step.submit, at);
      } else {
        await this.expectPage(step.expect, origin, at);
        continue;
      }
      fail(`${at}: the page ${this.page.url()} failed:`, await this.problems(from, origin));
    }
  }

  private async open(url: string): Promise<void> {
    const response = await this.page.goto(url, { waitUntil: 'load' });
    if (!response?.ok()) {
      throw new Error(`${url} answered ${response ? response.status() : 'nothing'}`);
    }
    await this.page.waitForLoadState('networkidle');
  }

  /** Presses a form's submit button and waits for the page the post leads to. */
  private async submit(name: string, at: string): Promise<void> {
    const button = this.page.getByRole('button', { name, exact: true });
    // Without JavaScript only a form's submit button does anything.
    const submits = await button.evaluate(
      (element) =>
        (element instanceof HTMLButtonElement || element instanceof HTMLInputElement) &&
        (element.type === 'submit' || element.type === 'image') &&
        element.form !== null
    );
    if (!submits) {
      throw new Error(`${at}: "${name}" is not a submit button of a form, so it does nothing`);
    }
    await Promise.all([
      this.page.waitForEvent('load', { timeout: SUBMIT_TIMEOUT }),
      button.click({ timeout: SUBMIT_TIMEOUT }),
    ]);
    await this.page.waitForLoadState('networkidle');
  }

  private async expectPage(
    expected: Extract<FlowStep, { expect: unknown }>['expect'],
    origin: string,
    at: string
  ): Promise<void> {
    if (expected.url !== undefined) {
      const url = new URL(this.page.url());
      const wanted = new URL(expected.url, origin);
      const sameQuery = !expected.url.includes('?') || url.search === wanted.search;
      expect(
        url.origin === wanted.origin && url.pathname === wanted.pathname && sameQuery,
        `${at}: the page is ${url.href}`
      ).toBe(true);
    }
    if (expected.heading !== undefined) {
      await expect(
        this.page.getByRole('heading', { name: expected.heading, exact: true }),
        at
      ).toBeVisible();
    }
    if (expected.text !== undefined) {
      await expect(this.page.getByText(expected.text).first(), at).toBeVisible();
    }
  }

  /** The problems of the page now loaded, with the requests made since `from`. */
  private async problems(from: number, origin: string): Promise<string[]> {
    // Off the app's origin it is not a ceremony page: the client's own page, for one.
    if (new URL(this.page.url()).origin !== origin) return [];
    const problems: string[] = [];
    if ((await this.page.locator('h1').count()) === 0) {
      problems.push('shows no <h1> with JavaScript off: is it drawn by a script?');
    }
    problems.push(...(await checkForms(this.page, origin, this.csrf)));
    problems.push(...(await this.page.evaluate(readInlineCode, null)));
    problems.push(...foreignRequests(this.log.since(from), origin));
    return problems;
  }
}

function describe(step: FlowStep): string {
  if ('goto' in step) return `goto ${step.goto}`;
  if ('fill' in step) return `fill "${step.fill.label}"`;
  if ('submit' in step) return `submit "${step.submit}"`;
  return `expect ${JSON.stringify(step.expect)}`;
}

/**
 * The Playwright test with the `noJs` fixture: a fresh browser context with JavaScript off and
 * the run's locale, time zone and viewport, closed after the test.
 */
export const test = base.extend<{ noJs: NoJs }>({
  noJs: async ({ browser, locale, timezoneId, viewport }, use) => {
    const context = await browser.newContext({
      javaScriptEnabled: false,
      bypassCSP: true,
      locale,
      timezoneId,
      viewport,
    });
    try {
      await use(new NoJs(await context.newPage(), loadCsrfField()));
    } finally {
      await context.close();
    }
  },
});

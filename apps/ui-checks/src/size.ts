import type { Page, Request } from '@playwright/test';

import { type Budget, type Measurement, overBudget, transferBytesOf } from './ceremony.js';
import { fail } from './page.js';
import { factsOf, foreignRequests, readInlineCode } from './page-code.js';

/** One request of a page load, as the size check counts it. */
export interface SizeRow {
  url: string;
  /** Playwright's resource type: `document`, `stylesheet`, `script`, `font`, … */
  kind: string;
  /** The answer's status; 0 when the request failed. */
  status: number;
  /** Its body as a compressing proxy sends it (`transferBytesOf`); 0 for a redirect. */
  bytes: number;
}

export interface PageSize extends Measurement {
  rows: SizeRow[];
}

async function rowOf(request: Request): Promise<SizeRow> {
  const response = await request.response();
  const status = response?.status() ?? 0;
  const redirect = status >= 300 && status < 400;
  const body =
    response && !redirect ? await response.body().catch(() => Buffer.alloc(0)) : Buffer.alloc(0);
  return {
    url: request.url(),
    kind: request.resourceType(),
    status,
    bytes: transferBytesOf(body, response?.headers()['content-type']),
  };
}

/** The total of the rows: every byte, the script's, and the number of requests. */
export function sizeOf(rows: readonly SizeRow[]): PageSize {
  return {
    rows: [...rows],
    transferBytes: rows.reduce((sum, row) => sum + row.bytes, 0),
    scriptBytes: rows
      .filter((row) => row.kind === 'script')
      .reduce((sum, row) => sum + row.bytes, 0),
    requests: rows.length,
  };
}

export interface CheckSizeOptions {
  /** The page's id, `<app>/<page>[/<state>]`, which the messages name. */
  id: string;
  budget: Budget;
  /** Called with what was measured before any failure, to keep it in the report. */
  measured?: (size: PageSize) => Promise<void>;
}

/**
 * The size check of a ceremony page (ADR-020 §5 criterion 5): loads `url` with JavaScript on
 * into the page, whose context must be fresh, so the cache is cold, and counts every request
 * until the network is idle, with the bytes of each body as a compressing proxy sends it. Over
 * the budget fails, one line per number naming the page, the size and the budget. So does a
 * request to another origin, and inline code in the HTML the server sent or in the page once
 * its scripts ran: a page that needs JavaScript is checked here too.
 *
 * The page's context should bypass its Content-Security-Policy (`bypassCSP`), so that a request
 * the proxy's policy would refuse is still made, and seen.
 */
export async function checkSize(
  page: Page,
  url: string,
  options: CheckSizeOptions
): Promise<PageSize> {
  const requests: Request[] = [];
  const listener = (request: Request) => requests.push(request);
  page.on('request', listener);
  let html: string;
  try {
    const response = await page.goto(url, { waitUntil: 'load' });
    if (!response?.ok()) {
      throw new Error(`${url} answered ${response ? response.status() : 'nothing'}`);
    }
    html = await response.text();
    await page.waitForLoadState('networkidle');
  } finally {
    page.off('request', listener);
  }
  const size = sizeOf(await Promise.all(requests.map(rowOf)));
  await options.measured?.(size);

  const origin = new URL(url).origin;
  const facts = requests.map((request) => factsOf(request, page));
  const served = await page.evaluate(readInlineCode, html);
  const live = await page.evaluate(readInlineCode, null);
  const problems = [
    ...overBudget(options.id, size, options.budget),
    ...foreignRequests(facts, origin),
    ...served.map((code) => `the HTML holds ${code}`),
    ...live.filter((code) => !served.includes(code)).map((code) => `its scripts add ${code}`),
  ];
  if (problems.length > 0) {
    problems.push(
      `measured: ${size.rows.map((row) => `${row.kind} ${new URL(row.url).pathname} ${row.bytes}`).join(', ')}`
    );
  }
  fail(`Size and code check of ${options.id} (${url}) failed:`, problems);
  return size;
}

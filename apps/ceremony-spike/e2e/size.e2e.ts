/**
 * What the password page costs to load with JavaScript on and an empty cache
 * (#471): every response the page needs, by kind, as served and as a
 * compressing proxy would send it. The budget for UIP-06 is proposed from
 * these numbers (ADR-020 §6, "Spike result").
 */
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';

import { expect, type Page, type Response, test } from '@playwright/test';

import { record, type Setup, startSignIn } from './support';

/**
 * The budget proposed for the password page (#572): every response of a cold
 * load with JavaScript on, as a compressing proxy sends it (gzip; fonts as
 * they are). The spike measured 44.3 KB in 5 requests, 0.6 KB of it script;
 * the budget is that plus 20%, rounded up, as #572 starts its budgets.
 */
const BUDGET = { bytes: 52 * 1024, scriptBytes: 1024, requests: 6 } as const;

interface Row {
  readonly kind: string;
  readonly url: string;
  readonly bytes: number;
  readonly gzip: number;
  readonly brotli: number;
}

/** Fonts and images are compressed already: a proxy sends them as they are. */
const PRECOMPRESSED = new Set(['font', 'image']);

async function measurePasswordPage(page: Page, setup: Setup): Promise<Row[]> {
  // The identifier page loads without its scripts, so that under `hydrate`
  // its form survives (ceremony.e2e.ts) and posts.
  await page.route('**/ui/assets/*.js', (route) => route.abort());
  await startSignIn(page, setup);
  await page.getByLabel('Email or username').fill('alice@example.com');
  await page.unrouteAll();
  // Routing turns the browser's cache off, so the page loads as on a first visit.
  await page.route('**/*', (route) => route.continue());
  const responses: Response[] = [];
  page.on('response', (response) => {
    if (response.request().method() === 'GET' && response.status() === 200) {
      responses.push(response);
    }
  });
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.waitForURL(/\/ui\/interaction\//);
  await page.waitForLoadState('networkidle');
  const rows: Row[] = [];
  for (const response of responses) {
    const body = await response.body();
    const kind = response.request().resourceType();
    const raw = body.length;
    rows.push({
      kind,
      url: new URL(response.url()).pathname,
      bytes: raw,
      // A proxy sends a response compressed only when that makes it smaller.
      gzip: PRECOMPRESSED.has(kind)
        ? raw
        : Math.min(raw, gzipSync(body, { level: 9 }).length),
      brotli: PRECOMPRESSED.has(kind)
        ? raw
        : Math.min(
            raw,
            brotliCompressSync(body, {
              params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
            }).length
          ),
    });
  }
  return rows;
}

function totals(rows: readonly Row[]) {
  const byKind: Record<
    string,
    { bytes: number; gzip: number; brotli: number }
  > = {};
  for (const row of rows) {
    const sum = (byKind[row.kind] ??= { bytes: 0, gzip: 0, brotli: 0 });
    sum.bytes += row.bytes;
    sum.gzip += row.gzip;
    sum.brotli += row.brotli;
  }
  const all = rows.reduce(
    (sum, row) => ({
      bytes: sum.bytes + row.bytes,
      gzip: sum.gzip + row.gzip,
      brotli: sum.brotli + row.brotli,
    }),
    { bytes: 0, gzip: 0, brotli: 0 }
  );
  return { byKind, all };
}

for (const setup of ['static', 'hydrate'] as const) {
  test(`${setup}: the password page's transfer size, JavaScript on`, async ({
    page,
  }, testInfo) => {
    const rows = await measurePasswordPage(page, setup);
    await record(testInfo, 'responses', rows);
    const sums = totals(rows);
    await record(testInfo, 'totals', sums);
    expect(rows.some((row) => row.kind === 'document')).toBe(true);
    const withinBudget =
      sums.all.gzip <= BUDGET.bytes &&
      (sums.byKind['script']?.gzip ?? 0) <= BUDGET.scriptBytes &&
      rows.length <= BUDGET.requests;
    await record(testInfo, 'requests', rows.length);
    await record(testInfo, 'within the proposed budget', withinBudget);
    // The server-only page meets it; Start's hydrating page does not.
    expect(withinBudget).toBe(setup === 'static');
  });
}

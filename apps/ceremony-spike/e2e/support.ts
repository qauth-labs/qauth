import { expect, type Page, type TestInfo } from '@playwright/test';

import { STUB_PASSWORD } from '../harness/interaction-stub.mts';
import { CLIENT_ORIGIN, ORIGINS, PORTS } from '../harness/ports.mts';

export { CLIENT_ORIGIN, ORIGINS, PORTS, STUB_PASSWORD };

export type Setup = keyof typeof ORIGINS;

/** One CSP violation, from whichever source saw it. */
export interface Violation {
  readonly source: 'event' | 'console' | 'report';
  readonly directive: string;
  readonly blocked: string;
}

/**
 * Collects every CSP violation of a page three ways: the
 * `securitypolicyviolation` event (JavaScript on), the browser's console
 * message (both) and the report the browser sends the proxy's `report-uri`
 * (both). Call `start` before the first navigation and `read` at the end.
 */
export function violationsOf(page: Page, setup: Setup) {
  const seen: Violation[] = [];
  return {
    async start(): Promise<void> {
      await page.request.delete(`${ORIGINS[setup]}/__spike/csp-reports`);
      await page.exposeBinding(
        '__spikeViolation',
        (_source, directive: string, blocked: string) => {
          seen.push({ source: 'event', directive, blocked });
        }
      );
      await page.addInitScript(() => {
        document.addEventListener('securitypolicyviolation', (event) => {
          (
            window as unknown as {
              __spikeViolation: (d: string, b: string) => void;
            }
          ).__spikeViolation(event.effectiveDirective, event.blockedURI);
        });
      });
      page.on('console', (message) => {
        const text = message.text();
        if (/Content Security Policy/.test(text)) {
          // Chromium names the directive as the policy writes it ('style-src'),
          // the event and the report name the one that applied ('style-src-attr').
          const directive =
            /directive:? ["']([a-z-]+)/.exec(text)?.[1] ?? 'unknown';
          seen.push({
            source: 'console',
            directive,
            blocked: text.slice(0, 160),
          });
        }
      });
    },
    /** Everything seen; waits a moment for reports still in flight. */
    async read(): Promise<Violation[]> {
      await page.waitForTimeout(500);
      const response = await page.request.get(
        `${ORIGINS[setup]}/__spike/csp-reports`
      );
      const reports = (await response.json()) as Array<{
        'csp-report'?: {
          'effective-directive'?: string;
          'blocked-uri'?: string;
        };
      }>;
      return [
        ...seen,
        ...reports.map((report) => ({
          source: 'report' as const,
          directive: report['csp-report']?.['effective-directive'] ?? 'unknown',
          blocked: report['csp-report']?.['blocked-uri'] ?? '',
        })),
      ];
    },
  };
}

/** Keeps a finding in the test's report: `name` and its JSON. */
export async function record(
  testInfo: TestInfo,
  name: string,
  value: unknown
): Promise<void> {
  await testInfo.attach(name, {
    body: JSON.stringify(value, null, 2),
    contentType: 'application/json',
  });
  console.log(`[spike] ${testInfo.title} — ${name}: ${JSON.stringify(value)}`);
}

/** Starts a sign-in on `setup`'s proxy and lands on the identifier step. */
export async function startSignIn(page: Page, setup: Setup): Promise<void> {
  await page.goto(`${ORIGINS[setup]}/authorize`);
  await expect(page).toHaveURL(/\/ui\/interaction\/[A-Za-z0-9_-]{43}$/);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
}

/** The current form's CSRF value. */
export const csrfOf = (page: Page) =>
  page.locator('input[name="csrf"]').inputValue();

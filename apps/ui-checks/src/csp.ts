/**
 * What a page does against its Content-Security-Policy, as the browser reports it: the
 * `securitypolicyviolation` events of the page, the console's "Content Security Policy" messages,
 * and any script error. The `csp` suite holds every ceremony page to none (#618): under the
 * reference proxy's policy (`script-src 'self'`, `style-src 'self'`, no nonce, `img-src 'self'
 * data:`), a page that loads an inline script or style, or anything of another origin, is
 * reported here.
 */
import type { Page } from '@playwright/test';

export interface PolicyViolation {
  /** Where it was seen: the page's event, the console, or a script error. */
  readonly source: 'event' | 'console' | 'script-error';
  /** The directive that refused it (`script-src-elem`, …); empty for a script error. */
  readonly directive: string;
  /** What was refused, or the console's or error's text. */
  readonly blocked: string;
}

export interface PolicyWatch {
  /** Everything seen since the watch began; waits a moment for events still in flight. */
  read(): Promise<PolicyViolation[]>;
}

/** The binding the page's listener calls; a name no page uses. */
const BINDING = '__uiChecksPolicyViolation';

/**
 * Watches `page` from its next navigation on. Call it before `page.goto`: the listener is an init
 * script, which runs before any of the page's own.
 */
export async function watchPolicy(page: Page): Promise<PolicyWatch> {
  const seen: PolicyViolation[] = [];
  await page.exposeBinding(
    BINDING,
    (_source, directive: unknown, blocked: unknown) => {
      seen.push({
        source: 'event',
        directive: String(directive),
        blocked: String(blocked),
      });
    }
  );
  await page.addInitScript((binding: string) => {
    document.addEventListener('securitypolicyviolation', (event) => {
      const report = (
        window as unknown as Record<string, (d: string, b: string) => void>
      )[binding];
      report?.(event.effectiveDirective, event.blockedURI);
    });
  }, BINDING);
  page.on('console', (message) => {
    const text = message.text();
    if (/Content Security Policy/i.test(text)) {
      // Chromium names the directive as the policy writes it (`style-src`); the event names the
      // one that applied (`style-src-attr`).
      const directive =
        /directive:? ["']([a-z-]+)/.exec(text)?.[1] ?? 'unknown';
      seen.push({ source: 'console', directive, blocked: text.slice(0, 240) });
    }
  });
  page.on('pageerror', (error) => {
    seen.push({
      source: 'script-error',
      directive: '',
      blocked: error.message.slice(0, 240),
    });
  });
  return {
    async read() {
      await page.waitForTimeout(250);
      return [...seen];
    },
  };
}

/** One line per violation, for a failure message. */
export function describeViolations(
  violations: readonly PolicyViolation[]
): string {
  return violations
    .map(({ source, directive, blocked }) =>
      source === 'script-error'
        ? `a script error: ${blocked}`
        : `${source}: ${directive} refused ${blocked}`
    )
    .join('\n');
}

// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * The code page's resend script (`resend.js`), run on a page shaped as the
 * code screen renders its resend form, with the clock faked.
 */

const SOURCE = readFileSync(join(import.meta.dirname, 'resend.js'), 'utf8');

/** The resend form, for a read whose resend_after is `wait`. */
const resendForm = (wait: string) => `
  <form method="post" action="/interaction/v1-rc.0/id/answer" data-answer>
    <input type="hidden" name="type" value="urn:qauth:ia:email_code:v1-rc.0">
    <p id="resend-wait" data-resend-wait>You can ask for a new code in ${wait} seconds.</p>
    <button type="submit" data-resend-after="${wait}" aria-describedby="resend-wait">Send a new code</button>
  </form>`;

const button = () => document.querySelector('[data-resend-after]') as HTMLButtonElement;
const waitLine = () => document.querySelector('[data-resend-wait]') as HTMLElement;

function run(html: string): void {
  document.body.innerHTML = html;
  new Function(SOURCE)();
}

afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('the resend script', () => {
  it("keeps the button disabled until the read's resend_after has passed", () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    run(resendForm('60'));
    expect(button().disabled).toBe(true);
    vi.advanceTimersByTime(59_000);
    expect(button().disabled).toBe(true);
    expect(waitLine().hidden).toBe(false);
    vi.advanceTimersByTime(1_000);
    expect(button().disabled).toBe(false);
    expect(waitLine().hidden).toBe(true);
    expect(button().hasAttribute('aria-describedby')).toBe(false);
  });

  it('leaves it enabled when a new code is due', () => {
    run(resendForm('0'));
    expect(button().disabled).toBe(false);
  });

  it('leaves it enabled for a wait that is not a number', () => {
    run(resendForm('soon'));
    expect(button().disabled).toBe(false);
  });
});

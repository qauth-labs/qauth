// @vitest-environment jsdom
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * The bot challenge's script (`challenge.js`), run on a page shaped as the
 * challenge screen renders it, against the contract's proof-of-work vectors.
 */

const SOURCE = readFileSync(join(import.meta.dirname, 'challenge.js'), 'utf8');
const VECTORS = JSON.parse(
  readFileSync(
    join(import.meta.dirname, '../../../../test-vectors/interaction/proof-of-work.json'),
    'utf8'
  )
) as {
  cases: Array<{
    id: string;
    input: { challenge: string; difficulty: number; captcha_token: string };
    expected: { smallest_solution?: boolean };
  }>;
};

/** The challenge page for `challenge` at `difficulty`. */
const page = (challenge: string, difficulty: number) => `
  <div role="alert" data-challenge-broken hidden>The check cannot run in this browser.</div>
  <form method="post" action="/interaction/v1-rc.0/id/answer" data-pow="${challenge}" data-difficulty="${difficulty}">
    <input type="hidden" name="captcha_token" value="">
    <p role="status" data-challenge-status data-done="Done. Press Continue." hidden>Solving the puzzle…</p>
    <button type="submit" disabled>Continue</button>
  </form>`;

/** Draw `html`, run the script, and wait for it to finish. */
async function run(html: string): Promise<void> {
  document.body.innerHTML = html;
  // The script calls an async function and drops its promise with `void`.
  // Without the `void`, that promise settles when the script is done.
  await new Function(
    `return ${SOURCE.replace(/^\/\/.*\nvoid /, '')
      .trim()
      .replace(/;$/, '')}`
  )();
}

const token = () => (document.querySelector('[name=captcha_token]') as HTMLInputElement).value;
const button = () => document.querySelector('[type=submit]') as HTMLButtonElement;
const status = () => document.querySelector('[data-challenge-status]') as HTMLElement;
const broken = () => document.querySelector('[data-challenge-broken]') as HTMLElement;

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

describe('the bot challenge script', () => {
  const smallest = VECTORS.cases.filter(({ expected }) => expected.smallest_solution);

  it('has vectors to check against', () => {
    expect(smallest.length).toBeGreaterThan(0);
  });

  for (const { id, input } of smallest) {
    it(`finds the smallest nonce, as the contract's vector "${id}" names it`, async () => {
      await run(page(input.challenge, input.difficulty));
      expect(token()).toBe(input.captcha_token);
      expect(button().disabled).toBe(false);
      expect(status().hidden).toBe(false);
      expect(status().textContent).toBe('Done. Press Continue.');
      expect(broken().hidden).toBe(true);
    });
  }

  it("solves the default difficulty's puzzle: the digest starts with 18 zero bits", async () => {
    const challenge = 'Y2VyZW1vbnktYXBwLWNoYWxsZW5nZS10ZXN0LTMyYnk';
    await run(page(challenge, 18));
    const digest = createHash('sha256').update(`${challenge}:${token()}`).digest();
    expect(digest[0]).toBe(0);
    expect(digest[1]).toBe(0);
    expect((digest[2] as number) >> 6).toBe(0);
  });

  it('shows the error state and keeps Continue disabled without Web Crypto', async () => {
    vi.stubGlobal('crypto', {});
    await run(page('Y2hhbGxlbmdl', 8));
    expect(broken().hidden).toBe(false);
    expect(status().hidden).toBe(true);
    expect(button().disabled).toBe(true);
    expect(token()).toBe('');
  });

  it('does nothing on a page without a puzzle', async () => {
    document.body.innerHTML = '<form><button type="submit" disabled>Continue</button></form>';
    await expect(run(document.body.innerHTML)).resolves.toBeUndefined();
    expect(button().disabled).toBe(true);
  });
});

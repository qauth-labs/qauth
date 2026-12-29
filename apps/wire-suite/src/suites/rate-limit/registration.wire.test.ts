import { describe, expect, it } from 'vitest';

import { openSignUp } from '../../fixtures/sign-up';
import { uniqueEmail } from '../../fixtures/users';
import { expectProblem } from '../../helpers/error-shape';
import { postAsPage, STEPS } from '../../helpers/interaction';

/**
 * The most sign-ups one address may start in an hour, whatever the settings:
 * each mails a code, and the server mails ten an hour for one address
 * (ADR-017 Decision 5). `REGISTRATION_RATE_LIMIT` may refuse earlier.
 */
const MOST_STARTS = 10;

/**
 * Runs in the `wire-budget` project, after every other wire test
 * (`sequence.groupOrder` in vitest.wire.config.mts): it spends the sign-up
 * budget of the address the suite connects from, and any sign-up after it
 * would be refused for the rest of the window.
 */
describe('[POST /interaction/v1-rc.0/{interactionId}/answer] sign-ups from one address, with the limits raised for the run (RFC 6585 §4)', () => {
  it('answers 429 with Retry-After and a too_many_requests problem once the budget is spent', async () => {
    let started = 0;
    for (;;) {
      // A new browser and a new address each time: only the address the suite
      // connects from is the same.
      const { browser, origin, id, view } = await openSignUp();
      expect(view.step).toBe(STEPS.identifier);
      const response = await postAsPage(browser.jar, origin, id, 'answer', {
        type: view.step,
        csrf: view.csrf,
        login_hint: uniqueEmail(),
      });

      if (response.status !== 200) {
        expect(response.headers.get('retry-after') ?? '').toMatch(/^[1-9]\d*$/);
        await expectProblem(response, {
          status: 429,
          code: 'too_many_requests',
        });
        return;
      }
      await response.body?.cancel();
      started += 1;
      expect(started, 'sign-ups started without a refusal').toBeLessThanOrEqual(
        MOST_STARTS
      );
    }
  });
});

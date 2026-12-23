import { describe, expect, it } from 'vitest';

import { wireConfig } from '../../config';
import { type OpenInteraction, signUpAtNewPassword } from '../../fixtures/sign-up';
import { uniqueEmail } from '../../fixtures/users';
import { expectProblem } from '../../helpers/error-shape';
import { answerStep, postAsPage, STEPS } from '../../helpers/interaction';

/**
 * The one password policy at sign-up, as a default deployment applies it
 * (#634): a new password of fewer than 15 characters, or equal to a common
 * password, is refused at the step that asks for it, which asks again and
 * lists every reason found, in the order the policy checks them. One over 256
 * UTF-16 code units never reaches the policy: the answer's schema refuses it
 * first.
 *
 * One sign-up serves every check, for each costs one of the few codes an hour
 * the server mails for one address (`fixtures/users.ts`). Every password here
 * is refused, so no account is created. It needs the mail sink, for the code
 * stands before the password.
 */

const { mailUrl } = wireConfig();

/** Answer the new-password step with `password`, which it must refuse and ask again: the reasons. */
async function reasonsOf(open: OpenInteraction, password: string): Promise<unknown> {
  const answered = await answerStep(open.browser.jar, open.origin, open.id, open.view, {
    new_password: password,
  });
  if (answered.result !== 'step') {
    throw new Error(`the password was accepted: ${answered.location.href}`);
  }
  expect(answered.interaction.step).toBe(STEPS.newPassword);
  expect(answered.interaction.error).toBe('password_rejected');
  return answered.interaction.params[STEPS.newPassword]?.['reasons'];
}

describe.skipIf(mailUrl === undefined)(
  '[POST /interaction/v1-rc.0/{interactionId}/answer] ADR-017 Decision 5 — a refused new password',
  () => {
    it('is asked for again with every reason, in the order checked, and one the schema refuses is a 400 invalid_answer problem', async () => {
      const open = await signUpAtNewPassword(uniqueEmail(), mailUrl as string);

      // A strong password of 14 characters, one below the default minimum.
      expect(await reasonsOf(open, 'Kx9#mQ2$vL7!pR')).toEqual(['too_short']);
      // A common one: its length first, then the list, then its score.
      expect(await reasonsOf(open, 'password')).toEqual(['too_short', 'blocklisted', 'too_weak']);

      const tooLong = await postAsPage(open.browser.jar, open.origin, open.id, 'answer', {
        type: open.view.step,
        csrf: open.view.csrf,
        new_password: 'a'.repeat(257),
      });
      await expectProblem(tooLong, { status: 400, code: 'invalid_answer' });
    });
  }
);

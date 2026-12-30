import { describe, expect, it } from 'vitest';

import { wireConfig } from '../../config';
import {
  type OpenInteraction,
  signUpAtNewPassword,
} from '../../fixtures/sign-up';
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

/**
 * Answer the new-password step with `password`, which it must refuse and ask
 * again: the reasons, and the sign-up at the step asked again, whose CSRF value
 * is a new one.
 */
async function refused(
  open: OpenInteraction,
  password: string
): Promise<{ reasons: unknown; open: OpenInteraction }> {
  const answered = await answerStep(
    open.browser.jar,
    open.origin,
    open.id,
    open.view,
    {
      new_password: password,
    }
  );
  if (answered.result !== 'step') {
    throw new Error(`the password was accepted: ${answered.location.href}`);
  }
  expect(answered.interaction.step).toBe(STEPS.newPassword);
  expect(answered.interaction.error).toBe('password_rejected');
  return {
    reasons: answered.interaction.params[STEPS.newPassword]?.['reasons'],
    open: { ...open, view: answered.interaction },
  };
}

describe.skipIf(mailUrl === undefined)(
  '[POST /interaction/v1-rc.0/{interactionId}/answer] ADR-017 Decision 5 — a refused new password',
  () => {
    it('is asked for again with every reason, in the order checked, and one the schema refuses is a 400 invalid_answer problem', async () => {
      const open = await signUpAtNewPassword(uniqueEmail(), mailUrl as string);

      // A strong password of 14 characters, one below the default minimum.
      const short = await refused(open, 'Kx9#mQ2$vL7!pR');
      expect(short.reasons).toEqual(['too_short']);
      // A common one: its length first, then the list, then its score.
      const common = await refused(short.open, 'password');
      expect(common.reasons).toEqual(['too_short', 'blocklisted', 'too_weak']);

      const { view } = common.open;
      const tooLong = await postAsPage(
        open.browser.jar,
        open.origin,
        open.id,
        'answer',
        {
          type: view.step,
          csrf: view.csrf,
          new_password: 'a'.repeat(257),
        }
      );
      await expectProblem(tooLong, { status: 400, code: 'invalid_answer' });
    });
  }
);

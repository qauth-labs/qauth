import { FIPA_STEP_NAMES } from '@qauth-labs/server-step-grammar';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import { signInPolicy } from '../testing/fakes';
import { flowAnswer } from '../testing/flow-answer';
import { fakeAssertion, fakeRegistration } from '../testing/memory-passkeys';
import {
  answer,
  build,
  type Built,
  context,
  type Ctx,
  firstCode,
  HOSTED,
  kept,
  owed,
  paramsOf,
  signIn,
  USER,
} from '../testing/required-action-account';
import type { RoundResult } from './round';
import { totpCode, totpStep } from './totp';

/**
 * The walks of `core.required-actions` (graphs/flows/core/required-actions, #700), each on the engine
 * itself over memory. The flow is a stretch inside the engine: it answers its caller, a transport,
 * with data, and no address leads to it alone.
 */

const { id, walk } = flowWalks('core/required-actions');
const SIX_MINUTES = 6 * 60_000;
const down = async (): Promise<never> => {
  throw new Error('the store is down');
};

/** The person registers the passkey `offered` asks for. */
const register = (built: Built, offered: RoundResult, ctx: Ctx) =>
  built.engine.advance(
    kept(offered),
    answer('webauthn_create', {
      webauthn_response: fakeRegistration('credential-new', paramsOf(offered)),
    }),
    ctx
  );

/** An account with an authenticator app signs in with its password and that app's code. */
async function signInWithApp(built: Built, ctx: Ctx): Promise<RoundResult> {
  if (built.secret === null) throw new Error('no authenticator app');
  const otp = totpCode(built.secret, totpStep(built.clock.now()));
  return built.engine.advance(
    kept(await signIn(built, ctx)),
    answer('totp', { otp }),
    ctx
  );
}

/** The sign-in went past the stretch: it completed, or it asks for the step after. */
function expectContinued(result: RoundResult): void {
  if (result.kind === 'complete') return;
  expect(result).toMatchObject({
    kind: 'step',
    offer: { current: { step: 'recovery_codes' } },
  });
}

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, an authenticator app an admin required`, () => {
  it('is set up after the password, and the action is cleared', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built);

    await walk(
      { events: ['FACTORS_DONE', 'DONE', 'DONE'], ends: 'continued' },
      async () => {
        expectContinued(await firstCode(built, await signIn(built, ctx), ctx));
        expect(built.totp.rows.size).toBe(1);
        expect(owed(built)).toEqual([]);
      }
    );
  });

  it('asks nothing of an account that holds one, and is cleared', async () => {
    const built = await build(['setup_mfa'], { totp: true });

    await walk(
      {
        given: { secondFactor: 'totp' },
        events: ['FACTORS_DONE'],
        ends: 'continued',
      },
      async () => {
        expectContinued(await signInWithApp(built, context(built)));
        expect(built.required.cleared).toHaveLength(1);
      }
    );
  });

  it('sends the person elsewhere where the transport cannot serve the set-up', async () => {
    const built = await build(['setup_mfa']);

    await walk(
      {
        given: { totpServed: false },
        events: ['FACTORS_DONE'],
        ends: 'redirected',
      },
      async () => {
        const result = await signIn(
          built,
          context(built, { serves: FIPA_STEP_NAMES })
        );
        expect(owed(built)).toEqual(['setup_mfa']);
        return flowAnswer(result);
      }
    );
  });

  it('ends the transaction when the password is too old to bind one', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built);

    await walk(
      { events: ['FACTORS_DONE', 'FAIL.ended'], ends: 'ended' },
      async () => {
        const offered = await signIn(built, ctx);
        built.clock.advance(SIX_MINUTES);
        const result = await firstCode(built, offered, ctx);
        expect(built.totp.rows.size).toBe(0);
        expect(owed(built)).toEqual(['setup_mfa']);
        return flowAnswer(result);
      }
    );
  });

  it('refuses a code that is no code', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built);

    await walk(
      { events: ['FACTORS_DONE', 'FAIL.invalid'], ends: 'answerRefused' },
      async () => {
        const offered = await signIn(built, ctx);
        return flowAnswer(
          await built.engine.advance(
            kept(offered),
            answer('totp_setup', { otp: 'no code' }),
            ctx
          )
        );
      }
    );
  });

  it('refuses the round when the app cannot be stored', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built);
    built.totp.bind = down;

    await walk(
      { events: ['FACTORS_DONE', 'FAIL.store'], ends: 'unavailable' },
      async () => {
        const result = await firstCode(built, await signIn(built, ctx), ctx);
        expect(owed(built)).toEqual(['setup_mfa']);
        return flowAnswer(result);
      }
    );
  });

  it('refuses the round when the action cannot be cleared', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built);
    built.required.clear = down;

    await walk(
      { events: ['FACTORS_DONE', 'DONE', 'FAIL.store'], ends: 'unavailable' },
      async () => {
        const result = await firstCode(built, await signIn(built, ctx), ctx);
        expect(built.totp.rows.size).toBe(1);
        return flowAnswer(result);
      }
    );
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a passkey an admin required`, () => {
  const given = { mfaOwed: false, passkeyOwed: true };

  it('is asked for in each round until the person registers one, and the action is cleared', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);

    await walk(
      {
        given,
        events: ['FACTORS_DONE', 'ROUND', 'PASSKEY', 'DONE', 'DONE'],
        ends: 'continued',
      },
      async () => {
        const again = await built.engine.advance(
          kept(await signIn(built, ctx)),
          null,
          ctx
        );
        expect(paramsOf(again)).toMatchObject({ optional: false });
        expectContinued(await register(built, again, ctx));
        expect(built.passkeys.passkeys.has('credential-new')).toBe(true);
        expect(owed(built)).toEqual([]);
      }
    );
  });

  it('has no skip: an empty answer is refused', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);

    await walk(
      { given, events: ['FACTORS_DONE', 'EMPTY'], ends: 'answerRefused' },
      async () => {
        const offered = await signIn(built, ctx);
        const result = await built.engine.advance(
          kept(offered),
          answer('webauthn_create', {}),
          ctx
        );
        expect(owed(built)).toEqual(['setup_passkey']);
        return flowAnswer(result);
      }
    );
  });

  it('asks nothing of an account that holds one, and is cleared', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);

    await walk(
      {
        given: { ...given, secondFactor: 'passkey' },
        events: ['FACTORS_DONE'],
        ends: 'continued',
      },
      async () => {
        const held = { id: 'credential-held', userId: USER, disabled: false };
        built.passkeys.passkeys.set(held.id, held);
        built.passkeys.onBind?.(held);
        const offered = await signIn(built, ctx);
        const proof = {
          webauthn_response: fakeAssertion(held.id, paramsOf(offered)),
        };
        expectContinued(
          await built.engine.advance(
            kept(offered),
            answer('webauthn_get', proof),
            ctx
          )
        );
        expect(built.required.cleared).toMatchObject([
          { action: 'setup_passkey' },
        ]);
      }
    );
  });

  it('is not asked for while the realm does not allow passkeys, and stays owed', async () => {
    const built = await build(['setup_passkey']);
    built.policy.policy = signInPolicy({ methods: ['password'] });

    await walk(
      {
        given: { ...given, passkeyAllowed: false },
        events: ['FACTORS_DONE'],
        ends: 'continued',
      },
      async () => {
        expectContinued(await signIn(built, context(built)));
        expect(owed(built)).toEqual(['setup_passkey']);
      }
    );
  });

  it('sends the person elsewhere where the transport cannot serve the registration', async () => {
    const built = await build(['setup_passkey']);
    const serves = HOSTED.filter((step) => step !== 'webauthn_create');

    await walk(
      {
        given: { ...given, passkeyServed: false },
        events: ['FACTORS_DONE'],
        ends: 'redirected',
      },
      async () => flowAnswer(await signIn(built, context(built, { serves })))
    );
    expect(owed(built)).toEqual(['setup_passkey']);
  });

  it('is not asked for once the password is too old to bind one: the transaction ends', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);

    await walk(
      {
        given: { ...given, fresh: false },
        events: ['FACTORS_DONE'],
        ends: 'ended',
      },
      async () => {
        const offered = await signIn(built, ctx);
        built.clock.advance(SIX_MINUTES);
        return flowAnswer(await built.engine.advance(kept(offered), null, ctx));
      }
    );
  });

  it('ends the transaction when the password grows too old while the passkey is verified', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);
    const verify = built.passkeys.verifyRegistration.bind(built.passkeys);
    built.passkeys.verifyRegistration = async (input) => {
      built.clock.advance(SIX_MINUTES);
      return verify(input);
    };

    await walk(
      {
        given,
        events: ['FACTORS_DONE', 'PASSKEY', 'FAIL.ended'],
        ends: 'ended',
      },
      async () => {
        const result = await register(built, await signIn(built, ctx), ctx);
        expect(built.passkeys.calls).toContain('verifyRegistration');
        expect(built.passkeys.passkeys.size).toBe(0);
        return flowAnswer(result);
      }
    );
  });

  it('refuses the round when the passkey cannot be stored', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);
    built.passkeys.bind = down;

    await walk(
      {
        given,
        events: ['FACTORS_DONE', 'PASSKEY', 'FAIL.store'],
        ends: 'unavailable',
      },
      async () =>
        flowAnswer(await register(built, await signIn(built, ctx), ctx))
    );
    expect(owed(built)).toEqual(['setup_passkey']);
  });

  it('refuses the round when the action cannot be cleared', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);
    built.required.clear = down;

    await walk(
      {
        given,
        events: ['FACTORS_DONE', 'PASSKEY', 'DONE', 'FAIL.store'],
        ends: 'unavailable',
      },
      async () =>
        flowAnswer(await register(built, await signIn(built, ctx), ctx))
    );
    expect(built.passkeys.passkeys.has('credential-new')).toBe(true);
  });
});

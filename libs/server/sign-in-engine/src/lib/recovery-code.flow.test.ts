import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import { signInPolicy } from '../testing/fakes';
import { flowAnswer } from '../testing/flow-answer';
import { createMemoryTotp } from '../testing/memory-totp';
import {
  answer,
  build,
  type Built,
  codeAnswer,
  context,
  enrolled,
  fakeTotp,
  FIPA_SERVES,
  issued,
  kept,
  manualClock,
  NO_CHALLENGE,
  passkeyAccount,
  provedTotp,
  signIn,
  totpAccount,
} from '../testing/recovery-code-account';
import { generateRecoveryCode } from './recovery-codes';
import type { RoundContext, RoundResult } from './round';

/**
 * The walks of `core.recovery-code` (graphs/flows/core/recovery-code, #649), each on the engine itself
 * over memory. The flow is a stretch inside the engine: it answers its caller, a transport, with data,
 * and no address leads to it alone. Its screens are replayed in a browser (binding.yaml), and the read
 * that shows a set once is the Interaction API's (interaction.test.ts of apps/auth-server).
 */

const { id, walk } = flowWalks('core/recovery-code');
const down = async (): Promise<never> => {
  throw new Error('the store is down');
};
const CONFIRMED = answer('recovery_codes', { acknowledged: true });

/** A sign-in at the offer of a recovery code, with a set the person saved. */
async function offered(built: Built = build(), ctx: RoundContext = context()) {
  const set = await issued(built);
  const at = await signIn(built, ctx);
  return { built, ctx, set, at };
}

const send = (built: Built, at: RoundResult, code: string, ctx: RoundContext) =>
  built.engine.advance(kept(at), codeAnswer(code), ctx);

/** The engine goes on past the stretch with the factor it proved: what the graph calls `continue`. */
function continued(result: RoundResult) {
  expect(result).toMatchObject({
    kind: 'complete',
    signIn: { amr: ['pwd', 'otp', 'mfa'] },
  });
  return { kind: 'continue', body: { verified: 'totp' } };
}

/** An account with an authenticator app the policy asks for, and a set the person saved. */
async function withFactorStep() {
  const totp = fakeTotp();
  const built = build(totpAccount(), { steps: [totp.handler] });
  built.policy.policy = signInPolicy({ mfa: 'required' });
  return { ...(await offered(built)), totp };
}
const FACTOR_STEP = { factorStep: 'served' } as const;

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the offer after the first factor`, () => {
  it('is a recovery code, and stays while no answer comes', async () => {
    await walk(
      { events: ['DONE', 'ROUND'], ends: 'offeringRecoveryCode' },
      async () => {
        const { built, at, ctx } = await offered();
        expect(at).toMatchObject({
          kind: 'step',
          offer: { current: { step: 'recovery_code' } },
        });
        return flowAnswer(await built.engine.advance(kept(at), null, ctx));
      }
    );
  });

  it('is the factor alone for a client that cannot serve a code', async () => {
    await walk(
      {
        given: { hostedPages: false, ...FACTOR_STEP },
        events: ['DONE'],
        ends: 'factorOffered',
      },
      async () => {
        const built = build(totpAccount(), { steps: [fakeTotp().handler] });
        const { at } = await offered(
          built,
          context({ serves: [...FIPA_SERVES, 'totp'] })
        );
        expect(at).toMatchObject({
          offer: { current: { step: 'totp' }, alternatives: [] },
        });
        return flowAnswer(at);
      }
    );
  });

  it('is the factor alone for an account with no code left', async () => {
    await walk(
      {
        given: { codesLeft: 'none', ...FACTOR_STEP },
        events: ['DONE'],
        ends: 'factorOffered',
      },
      async () => {
        const at = await signIn(
          build(totpAccount(), { steps: [fakeTotp().handler] })
        );
        expect(at).toMatchObject({
          offer: { current: { step: 'totp' }, alternatives: [] },
        });
        return flowAnswer(at);
      }
    );
  });

  it('is nothing while the codes cannot be read', async () => {
    await walk({ events: ['FAIL.store'], ends: 'unavailable' }, async () => {
      const built = build();
      await issued(built);
      vi.spyOn(built.codes, 'status').mockImplementation(down);
      return flowAnswer(await signIn(built));
    });
  });

  it('leaves the factor’s own step to answer', async () => {
    await walk(
      {
        given: { ...FACTOR_STEP },
        events: ['DONE', 'FACTOR'],
        ends: 'factorAnswered',
      },
      async () => {
        const { built, at, ctx, totp } = await withFactorStep();
        const done = await built.engine.advance(
          kept(at),
          answer('totp', { otp: '123456' }),
          ctx
        );
        expect(totp.verify).toHaveBeenCalledTimes(1);
        return continued(done);
      }
    );
  });

  it('refuses what is not shaped like a code', async () => {
    await walk(
      { events: ['DONE', 'MALFORMED'], ends: 'answerRefused' },
      async () => {
        const { built, at, ctx } = await offered();
        return flowAnswer(await send(built, at, 'not a code at all!!', ctx));
      }
    );
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a code the person types`, () => {
  it('completes the sign-in in place of the lost factor', async () => {
    await walk({ events: ['DONE', 'CODE'], ends: 'completed' }, async () => {
      const { built, at, set, ctx } = await offered();
      const done = await send(built, at, set[0] as string, ctx);
      expect(done).toMatchObject({
        signIn: { amr: ['pwd'], recoveryCode: true },
      });
      expect(built.codes.usedNotices).toHaveLength(1);
      return flowAnswer(done);
    });
  });

  /** An engine that can bind an authenticator app, over `account`. */
  const binding = (account = passkeyAccount()) =>
    build(account, { totp: createMemoryTotp(manualClock()) });

  it('never meets an MFA policy: the person binds a new factor first', async () => {
    await walk(
      {
        given: { mfaRequired: true },
        events: ['DONE', 'CODE'],
        ends: 'settingUpFactor',
      },
      async () => {
        const built = binding();
        built.policy.policy = signInPolicy({ mfa: 'required' });
        const { at, set, ctx } = await offered(built);
        const after = await send(built, at, set[0] as string, ctx);
        expect(after).toMatchObject({
          offer: { current: { step: 'totp_setup' } },
        });
        expect(built.codes.usedNotices).toHaveLength(1);
        return flowAnswer(after);
      }
    );
  });

  it('is followed by a new authenticator app in place of a disabled one, with no policy', async () => {
    await walk(
      {
        given: { totpDisabled: true },
        events: ['DONE', 'CODE'],
        ends: 'settingUpFactor',
      },
      async () => {
        const built = binding(totpAccount(true));
        const { at, set, ctx } = await offered(built);
        const after = await send(built, at, set[0] as string, ctx);
        expect(after).toMatchObject({
          offer: { current: { step: 'totp_setup' } },
        });
        return flowAnswer(after);
      }
    );
  });

  it('sends the person elsewhere where no new factor can be bound', async () => {
    await walk(
      {
        given: { mfaRequired: true, setUpServed: false },
        events: ['DONE', 'CODE'],
        ends: 'redirected',
      },
      async () => {
        const built = build(totpAccount(true), { steps: [fakeTotp().handler] });
        built.policy.policy = signInPolicy({ mfa: 'required' });
        const { at, set, ctx } = await offered(built);
        const after = await send(built, at, set[0] as string, ctx);
        expect(built.codes.usedNotices).toHaveLength(1);
        return flowAnswer(after);
      }
    );
  });

  it('is refused when it is wrong, and the next one may be right', async () => {
    const wrong = { event: 'CODE', then: { answer: 'wrong' } };
    const right = { event: 'CODE', then: { answer: 'unused' } };
    await walk(
      { events: ['DONE', wrong, 'DONE', 'DONE', wrong], ends: 'codeRefused' },
      async () => {
        const { built, at, ctx } = await offered();
        const refused = await send(built, at, generateRecoveryCode(), ctx);
        return flowAnswer(
          await send(built, refused, generateRecoveryCode(), ctx)
        );
      }
    );
    await walk(
      {
        events: ['DONE', wrong, 'DONE', 'DONE', 'ROUND', right],
        ends: 'completed',
      },
      async () => {
        const { built, at, set, ctx } = await offered();
        const refused = await send(built, at, generateRecoveryCode(), ctx);
        const again = await built.engine.advance(kept(refused), null, ctx);
        expect(again).toMatchObject({
          kind: 'step',
          offer: { current: { step: 'recovery_code' } },
        });
        return flowAnswer(await send(built, again, set[0] as string, ctx));
      }
    );
  });

  const refusedOnce = [
    'DONE',
    { event: 'CODE', then: { answer: 'wrong' } },
    'DONE',
    'DONE',
  ];

  it('may be followed by an answer that is no code, or by the factor’s own', async () => {
    await walk(
      { events: [...refusedOnce, 'MALFORMED'], ends: 'answerRefused' },
      async () => {
        const { built, at, ctx } = await offered();
        const refused = await send(built, at, generateRecoveryCode(), ctx);
        return flowAnswer(
          await send(built, refused, 'not a code at all!!', ctx)
        );
      }
    );
    await walk(
      {
        given: { ...FACTOR_STEP },
        events: [...refusedOnce, 'FACTOR'],
        ends: 'factorAnswered',
      },
      async () => {
        const { built, at, ctx } = await withFactorStep();
        const refused = await send(built, at, generateRecoveryCode(), ctx);
        return continued(
          await built.engine.advance(
            kept(refused),
            answer('totp', { otp: '123456' }),
            ctx
          )
        );
      }
    );
  });

  it('is refused like any other at the ceiling, and the person and the operator are told', async () => {
    const last = {
      event: 'CODE',
      then: { answer: 'wrong', ceiling: 'reached' },
    };
    await walk({ events: ['DONE', last], ends: 'codeRefused' }, async () => {
      const { built, ctx } = await offered(
        build(),
        context({ serves: NO_CHALLENGE })
      );
      let refused: RoundResult | undefined;
      for (let attempt = 1; attempt <= 100; attempt += 1) {
        expect(built.codes.ceilingNotices).toEqual([]);
        // Past the longest wait, in a sign-in of its own.
        built.clock.advance(16 * 60_000);
        refused = await send(
          built,
          await signIn(built, ctx),
          generateRecoveryCode(),
          ctx
        );
      }
      expect(built.codes.ceilingNotices).toHaveLength(1);
      return flowAnswer(refused as RoundResult);
    });
  });

  it('is not checked inside the ladder’s wait', async () => {
    const early = { event: 'CODE', then: { ladder: 'inWait' } };
    await walk({ events: ['DONE', early], ends: 'lockedOut' }, async () => {
      const { built, at, set, ctx } = await offered(
        build(),
        context({ serves: NO_CHALLENGE })
      );
      let last = at;
      for (let attempt = 1; attempt <= 5; attempt += 1) {
        last = await send(built, last, generateRecoveryCode(), ctx);
      }
      const checks = built.codes.hasher.verifications;
      const refused = await send(built, last, set[0] as string, ctx);
      expect(built.codes.hasher.verifications).toBe(checks);
      return flowAnswer(refused);
    });
  });

  it('is not checked while the ladder cannot count it', async () => {
    await walk(
      { events: ['DONE', 'CODE', 'FAIL.store'], ends: 'unavailable' },
      async () => {
        const { built, at, set, ctx } = await offered();
        vi.spyOn(built.ladder, 'reserve').mockImplementation(down);
        const refused = await send(built, at, set[0] as string, ctx);
        expect(built.codes.usedNotices).toEqual([]);
        return flowAnswer(refused);
      }
    );
  });

  it('is not taken while the set cannot be read', async () => {
    await walk(
      { events: ['DONE', 'CODE', 'DONE', 'FAIL.store'], ends: 'unavailable' },
      async () => {
        const { built, at, set, ctx } = await offered();
        vi.spyOn(built.codes, 'redeem').mockImplementation(down);
        return flowAnswer(await send(built, at, set[0] as string, ctx));
      }
    );
  });

  /** Makes `change` happen right after the code is taken. */
  function onceTaken(built: Built, change: () => void): void {
    const redeem = built.codes.redeem.bind(built.codes);
    vi.spyOn(built.codes, 'redeem').mockImplementation(async (input) => {
      const taken = await redeem(input);
      change();
      return taken;
    });
  }

  it('stays taken when the account cannot be read again', async () => {
    await walk(
      {
        events: ['DONE', 'CODE', 'DONE', 'DONE', 'FAIL.store'],
        ends: 'unavailable',
      },
      async () => {
        const { built, at, set, ctx } = await offered();
        onceTaken(built, () =>
          vi.spyOn(built.directory, 'findByUserId').mockImplementation(down)
        );
        const refused = await send(built, at, set[0] as string, ctx);
        expect(built.codes.usedNotices).toHaveLength(1);
        return flowAnswer(refused);
      }
    );
  });

  it('ends the sign-in of an account disabled since', async () => {
    await walk(
      {
        given: { accountChanged: true },
        events: ['DONE', 'CODE'],
        ends: 'ended',
      },
      async () => {
        const built = build();
        const { at, set, ctx } = await offered(built);
        onceTaken(built, () => {
          const { accounts } = built.directory;
          for (const name of accounts.keys()) {
            accounts.set(name, { ...passkeyAccount(), enabled: false });
          }
        });
        return flowAnswer(await send(built, at, set[0] as string, ctx));
      }
    );
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a new set shown before the sign-in completes`, () => {
  const OWED = { factorOwed: false, setOwed: true } as const;

  it('is not owed after the password alone', async () => {
    await walk(
      { given: { factorOwed: false }, events: [], ends: 'completed' },
      async () => {
        const built = build(passkeyAccount({ others: [] }));
        const done = await signIn(built);
        expect(built.codes.store.rows).toEqual([]);
        return flowAnswer(done);
      }
    );
  });

  it('is shown, and the sign-in completes once the person saved it', async () => {
    await walk(
      { given: OWED, events: ['DONE', 'CONFIRM'], ends: 'completed' },
      async () => {
        const { built, ctx } = enrolled();
        const shown = await provedTotp(built, ctx);
        expect(shown).toMatchObject({
          offer: { current: { step: 'recovery_codes' } },
        });
        return flowAnswer(
          await built.engine.advance(kept(shown), CONFIRMED, ctx)
        );
      }
    );
  });

  it('is shown anew when no confirmation comes, or when the one shown was replaced', async () => {
    await walk(
      { given: OWED, events: ['DONE', 'ROUND'], ends: 'offeringSet' },
      async () => {
        const { built, ctx } = enrolled();
        return flowAnswer(
          await built.engine.advance(
            kept(await provedTotp(built, ctx)),
            null,
            ctx
          )
        );
      }
    );
    await walk(
      { given: OWED, events: ['DONE', 'REPLACED'], ends: 'offeringSet' },
      async () => {
        const { built, ctx } = enrolled();
        const mine = await provedTotp(built, ctx);
        await provedTotp(built, ctx);
        const again = await built.engine.advance(kept(mine), CONFIRMED, ctx);
        expect(again).not.toMatchObject({
          personal: (mine as { personal: object }).personal,
        });
        return flowAnswer(again);
      }
    );
  });

  it('gives way to a set the person confirmed in another sign-in', async () => {
    await walk(
      { given: OWED, events: ['DONE', 'REPLACED', 'KEPT'], ends: 'completed' },
      async () => {
        const { built, ctx } = enrolled();
        const mine = await provedTotp(built, ctx);
        const theirs = await provedTotp(built, ctx);
        await built.engine.advance(kept(theirs), CONFIRMED, ctx);
        const theirSet = built.codes.store.rows.map((row) => row.id);
        const done = await built.engine.advance(kept(mine), CONFIRMED, ctx);
        expect(built.codes.store.rows.map((row) => row.id)).toEqual(theirSet);
        return flowAnswer(done);
      }
    );
  });

  it('needs a confirmation that is true', async () => {
    await walk(
      { given: OWED, events: ['DONE', 'MALFORMED'], ends: 'answerRefused' },
      async () => {
        const { built, ctx } = enrolled();
        const no = answer('recovery_codes', { acknowledged: false });
        return flowAnswer(
          await built.engine.advance(
            kept(await provedTotp(built, ctx)),
            no,
            ctx
          )
        );
      }
    );
  });

  it('is not written while the store is down', async () => {
    await walk(
      { given: OWED, events: ['FAIL.store'], ends: 'unavailable' },
      async () => {
        const { built, ctx } = enrolled();
        vi.spyOn(built.codes, 'issue').mockImplementation(down);
        const refused = await provedTotp(built, ctx);
        expect(built.codes.store.rows).toEqual([]);
        return flowAnswer(refused);
      }
    );
  });

  it('sends a client that cannot show it to the hosted pages', async () => {
    await walk(
      {
        given: { ...OWED, hostedPages: false },
        events: [],
        ends: 'redirected',
      },
      async () => {
        const { built, ctx } = enrolled(FIPA_SERVES);
        return flowAnswer(await provedTotp(built, ctx));
      }
    );
  });
});

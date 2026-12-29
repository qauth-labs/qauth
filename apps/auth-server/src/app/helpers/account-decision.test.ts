import { describe, expect, it } from 'vitest';

import {
  type AccountCandidate,
  type AccountDecisionInput,
  type AccountPrompt,
  decideAccount,
  UNUSABLE_ID_TOKEN_HINT,
} from './account-decision';

const NOW = Date.UTC(2026, 11, 6, 12, 0, 0);
const WINDOW_MS = 2 * 60 * 1000;
const HOUR_MS = 3_600_000;

const alice: AccountCandidate = {
  sid: '0190d7a2-0000-7000-8000-0000000000a1',
  userId: '0190d7a2-1111-7000-8000-0000000000a1',
  identifier: 'alice@example.com',
  authTime: NOW - HOUR_MS,
};
const bob: AccountCandidate = {
  sid: '0190d7a2-0000-7000-8000-0000000000b2',
  userId: '0190d7a2-1111-7000-8000-0000000000b2',
  identifier: 'bob@example.com',
  authTime: NOW - HOUR_MS,
};
/** An account whose identifier was lost with its side record. */
const carol: AccountCandidate = {
  sid: '0190d7a2-0000-7000-8000-0000000000c3',
  userId: '0190d7a2-1111-7000-8000-0000000000c3',
  authTime: NOW - HOUR_MS,
};

function decide(
  input: Partial<AccountDecisionInput<AccountCandidate>> & {
    readonly sessions: readonly AccountCandidate[];
  }
) {
  return decideAccount({
    active: input.sessions[0]?.sid ?? null,
    prompt: null,
    nowMs: NOW,
    freshAuthWindowMs: WINDOW_MS,
    ...input,
  });
}

describe('decideAccount: prompt=select_account (#548)', () => {
  it.each([
    ['no account', []],
    ['one account', [alice]],
    ['several accounts', [alice, bob]],
  ])('shows the chooser with %s', (_label, sessions) => {
    expect(decide({ sessions, prompt: 'select_account' })).toEqual({
      kind: 'chooser',
    });
  });

  it('shows the chooser even when a hint names a signed-in account', () => {
    expect(
      decide({
        sessions: [alice, bob],
        prompt: 'select_account',
        loginHint: bob.identifier,
      })
    ).toEqual({ kind: 'chooser' });
  });
});

describe('decideAccount: prompt=none (#548)', () => {
  it('answers login_required with no session', () => {
    expect(decide({ sessions: [], prompt: 'none' })).toEqual({
      kind: 'error',
      error: 'login_required',
      reason: 'prompt_none_no_session',
    });
  });

  it('uses the one session there is', () => {
    expect(decide({ sessions: [alice], prompt: 'none' })).toEqual({
      kind: 'session',
      session: alice,
    });
  });

  it('answers account_selection_required for several sessions and no hint', () => {
    expect(
      decide({ sessions: [alice, bob], prompt: 'none', active: alice.sid })
    ).toEqual({
      kind: 'error',
      error: 'account_selection_required',
      reason: 'prompt_none_account_selection_required',
    });
  });

  it('uses the session a login_hint names, among several, active or not', () => {
    expect(
      decide({
        sessions: [alice, bob],
        prompt: 'none',
        active: alice.sid,
        loginHint: 'bob@example.com',
      })
    ).toEqual({ kind: 'session', session: bob });
  });

  it('uses the session an id_token_hint names, among several', () => {
    expect(
      decide({
        sessions: [alice, bob],
        prompt: 'none',
        idTokenHint: { sub: bob.userId },
      })
    ).toEqual({ kind: 'session', session: bob });
  });

  it('answers login_required for a hint that names no signed-in account', () => {
    for (const hints of [
      { loginHint: 'dave@example.com' },
      { idTokenHint: { sub: '0190d7a2-1111-7000-8000-0000000000d4' } },
      // One that cannot be used names no account, whatever the login_hint says.
      { idTokenHint: UNUSABLE_ID_TOKEN_HINT, loginHint: bob.identifier },
    ] as Partial<AccountDecisionInput<AccountCandidate>>[]) {
      expect(
        decide({ sessions: [alice, bob], prompt: 'none', ...hints })
      ).toEqual({
        kind: 'error',
        error: 'login_required',
        reason: 'prompt_none_hint_not_signed_in',
      });
      // One session does not stand in for the account the hint names.
      expect(
        decide({ sessions: [alice], prompt: 'none', ...hints })
      ).toMatchObject({
        kind: 'error',
        error: 'login_required',
      });
    }
  });

  it('answers login_required when the account the request is for is older than max_age', () => {
    expect(decide({ sessions: [alice], prompt: 'none', maxAge: 60 })).toEqual({
      kind: 'error',
      error: 'login_required',
      reason: 'prompt_none_max_age_exceeded',
      session: alice,
    });
    expect(
      decide({
        sessions: [alice, bob],
        prompt: 'none',
        loginHint: bob.identifier,
        maxAge: 60,
      })
    ).toMatchObject({ kind: 'error', error: 'login_required', session: bob });
  });

  it('uses a session within max_age, counted in whole seconds', () => {
    const fresh = { ...alice, authTime: NOW - 60_999 };
    expect(decide({ sessions: [fresh], prompt: 'none', maxAge: 60 })).toEqual({
      kind: 'session',
      session: fresh,
    });
    expect(
      decide({
        sessions: [{ ...alice, authTime: NOW - 61_000 }],
        prompt: 'none',
        maxAge: 60,
      })
    ).toMatchObject({ kind: 'error', error: 'login_required' });
  });

  it('asks for a selection, not a sign-in, for several sessions and no hint, whatever max_age says', () => {
    expect(
      decide({ sessions: [alice, bob], prompt: 'none', maxAge: 0 })
    ).toMatchObject({
      kind: 'error',
      error: 'account_selection_required',
    });
  });
});

describe('decideAccount: prompt=login (#548)', () => {
  it('asks the account the request is for to sign in again, and keeps the others', () => {
    expect(
      decide({ sessions: [alice, bob], prompt: 'login', active: bob.sid })
    ).toEqual({
      kind: 'login',
      session: bob,
    });
    expect(
      decide({
        sessions: [alice, bob],
        prompt: 'login',
        active: bob.sid,
        loginHint: 'alice@example.com',
      })
    ).toEqual({ kind: 'login', session: alice });
  });

  it('goes on with an account that authenticated within the freshness window: the return trip', () => {
    const justNow = { ...bob, authTime: NOW - WINDOW_MS };
    expect(
      decide({
        sessions: [alice, justNow],
        prompt: 'login',
        active: justNow.sid,
      })
    ).toEqual({
      kind: 'session',
      session: justNow,
    });
  });

  it('asks for a sign-in to a new account with no session or a hint that names none', () => {
    expect(decide({ sessions: [], prompt: 'login' })).toEqual({
      kind: 'login',
      session: null,
    });
    expect(
      decide({
        sessions: [alice],
        prompt: 'login',
        loginHint: 'dave@example.com',
      })
    ).toEqual({
      kind: 'login',
      session: null,
    });
  });

  it('applies max_age as well: the freshness window does not widen it', () => {
    const justNow = { ...alice, authTime: NOW - 90_000 };
    expect(
      decide({ sessions: [justNow], prompt: 'login', maxAge: 30 })
    ).toEqual({
      kind: 'login',
      session: justNow,
    });
  });
});

describe.each<[string, AccountPrompt | null]>([
  ['no prompt', null],
  ['prompt=consent', 'consent'],
])('decideAccount: %s (#548)', (_label, prompt) => {
  it('asks for a sign-in with no session', () => {
    expect(decide({ sessions: [], prompt })).toEqual({
      kind: 'login',
      session: null,
    });
  });

  it('uses the one session there is', () => {
    expect(decide({ sessions: [alice], prompt })).toEqual({
      kind: 'session',
      session: alice,
    });
  });

  it('uses the active session among several', () => {
    expect(decide({ sessions: [alice, bob], prompt, active: bob.sid })).toEqual(
      {
        kind: 'session',
        session: bob,
      }
    );
  });

  it('uses the session a hint names rather than the active one', () => {
    expect(
      decide({
        sessions: [alice, bob],
        prompt,
        active: alice.sid,
        loginHint: 'BOB@Example.com ',
      })
    ).toEqual({ kind: 'session', session: bob });
    expect(
      decide({
        sessions: [alice, bob],
        prompt,
        active: alice.sid,
        loginHint: bob.userId,
      })
    ).toEqual({ kind: 'session', session: bob });
    expect(
      decide({
        sessions: [alice, bob],
        prompt,
        active: alice.sid,
        idTokenHint: { sub: bob.userId },
      })
    ).toEqual({ kind: 'session', session: bob });
  });

  it('matches an account whose identifier is lost by its sub only', () => {
    expect(
      decide({ sessions: [alice, carol], prompt, loginHint: carol.userId })
    ).toEqual({
      kind: 'session',
      session: carol,
    });
    expect(
      decide({
        sessions: [alice, carol],
        prompt,
        loginHint: 'carol@example.com',
      })
    ).toEqual({
      kind: 'login',
      session: null,
    });
  });

  it('asks for a sign-in to the account a hint names when the browser does not hold it', () => {
    expect(
      decide({ sessions: [alice, bob], prompt, loginHint: 'dave@example.com' })
    ).toEqual({
      kind: 'login',
      session: null,
    });
  });

  it('asks for a sign-in for an id_token_hint that cannot be used, rather than use another account', () => {
    expect(
      decide({ sessions: [alice], prompt, idTokenHint: UNUSABLE_ID_TOKEN_HINT })
    ).toEqual({
      kind: 'login',
      session: null,
    });
  });

  it('lets the id_token_hint decide over the login_hint', () => {
    expect(
      decide({
        sessions: [alice, bob],
        prompt,
        loginHint: alice.identifier,
        idTokenHint: { sub: bob.userId },
      })
    ).toEqual({ kind: 'session', session: bob });
  });

  it('shows the chooser for several sessions and none active', () => {
    expect(decide({ sessions: [alice, bob], prompt, active: null })).toEqual({
      kind: 'chooser',
    });
  });

  it('asks the account to sign in again when it is older than max_age', () => {
    expect(
      decide({ sessions: [alice, bob], prompt, active: alice.sid, maxAge: 60 })
    ).toEqual({
      kind: 'login',
      session: alice,
    });
    expect(
      decide({ sessions: [alice], prompt, maxAge: HOUR_MS / 1000 })
    ).toEqual({
      kind: 'session',
      session: alice,
    });
  });
});

import { describe, expect, it } from 'vitest';

import {
  actionInputOf,
  createActionRunner,
  MAX_ACTION_INPUT_BYTES,
  MAX_PENDING_PER_PERSON,
  PENDING_LIFETIME_MS,
  resumePath,
} from './account-actions';
import { type AccountApi, AccountApiError } from './account-api';

/** An account API that asks for a recent sign-in until `fresh` is set. */
function challengingApi() {
  const state = { fresh: false, calls: 0 };
  const api: AccountApi = {
    async call() {
      state.calls += 1;
      if (!state.fresh) {
        throw new AccountApiError(401, { code: 'insufficient_user_authentication', maxAge: 300 });
      }
      return { status: 200, data: { ok: true } };
    },
  };
  return { api, state };
}

const actions = {
  'test.change': { run: async (api: AccountApi) => (await api.call('PUT', '/x')).data },
};

/** The id a `signInAgain` answer keeps the action under. */
function idOf(url: string): string {
  const returnTo = new URL(url, 'https://account.example').searchParams.get('returnTo') ?? '';
  return new URL(returnTo, 'https://account.example').searchParams.get('resume') ?? '';
}

describe('the action runner', () => {
  it('keeps a challenged action for 10 minutes, and no longer', async () => {
    let now = 1_000_000;
    const runner = createActionRunner({ actions, now: () => now });
    const { api, state } = challengingApi();
    const run = await runner.run(
      api,
      'person',
      { action: 'run', name: 'test.change', input: undefined },
      '/'
    );
    expect(run.kind).toBe('signInAgain');
    const id = idOf((run as { url: string }).url);
    state.fresh = true;
    now += PENDING_LIFETIME_MS;
    expect(await runner.run(api, 'person', { action: 'resume', id }, '/')).toEqual({
      kind: 'closed',
    });
    expect(state.calls).toBe(1);
  });

  it('keeps a few actions of one person, the oldest going first, and another person’s untouched', async () => {
    const runner = createActionRunner({ actions });
    const { api, state } = challengingApi();
    const start = async (owner: string) =>
      idOf(
        (
          (await runner.run(
            api,
            owner,
            { action: 'run', name: 'test.change', input: undefined },
            '/'
          )) as {
            url: string;
          }
        ).url
      );
    const others = await start('other');
    const ids: string[] = [];
    for (let index = 0; index <= MAX_PENDING_PER_PERSON; index += 1)
      ids.push(await start('person'));
    state.fresh = true;
    expect(await runner.run(api, 'person', { action: 'resume', id: ids[0] ?? '' }, '/')).toEqual({
      kind: 'closed',
    });
    expect(
      (await runner.run(api, 'person', { action: 'resume', id: ids.at(-1) ?? '' }, '/')).kind
    ).toBe('done');
    expect((await runner.run(api, 'other', { action: 'resume', id: others }, '/')).kind).toBe(
      'done'
    );
  });

  it('refuses an input over 8 KiB, before the action runs', async () => {
    const runner = createActionRunner({ actions });
    const { api, state } = challengingApi();
    const big = { note: 'x'.repeat(MAX_ACTION_INPUT_BYTES) };
    expect(
      await runner.run(api, 'person', { action: 'run', name: 'test.change', input: big }, '/')
    ).toEqual({ kind: 'refused', status: 413, code: 'payload_too_large' });
    expect(state.calls).toBe(0);
  });

  it('reads a token the account API no longer takes as signed out', async () => {
    const runner = createActionRunner({
      actions: {
        'test.change': {
          run: async () => {
            throw new AccountApiError(401, { code: 'invalid_token' });
          },
        },
      },
    });
    const api: AccountApi = { call: async () => ({ status: 200, data: undefined }) };
    expect(
      await runner.run(api, 'person', { action: 'run', name: 'test.change', input: undefined }, '/')
    ).toEqual({ kind: 'signedOut' });
  });
});

describe('the page’s post', () => {
  it('takes a run with a dotted name, or a resume with an id the console made', () => {
    expect(actionInputOf({ action: 'run', name: 'password.change', input: { a: 1 } })).toEqual({
      action: 'run',
      name: 'password.change',
      input: { a: 1 },
    });
    expect(actionInputOf({ action: 'resume', id: 'A'.repeat(22) })).toEqual({
      action: 'resume',
      id: 'A'.repeat(22),
    });
    for (const body of [
      null,
      [],
      { action: 'run' },
      { action: 'run', name: '__proto__' },
      { action: 'run', name: 'a.b.c.d.e' },
      { action: 'resume', id: 'A'.repeat(23) },
      { action: 'other' },
    ]) {
      expect(actionInputOf(body), JSON.stringify(body)).toBeUndefined();
    }
  });

  it('comes back to its page with the kept action named', () => {
    expect(resumePath('/security?tab=password', 'abc')).toBe('/security?tab=password&resume=abc');
    expect(resumePath('/security?resume=old', 'new')).toBe('/security?resume=new');
  });
});

import { describe, expect, it, vi } from 'vitest';

import {
  actionInputOf,
  type ActionOwner,
  ActionRefused,
  createActionRunner,
  FreshSignInNeeded,
  MAX_ACTION_INPUT_BYTES,
  MAX_PENDING_PER_PERSON,
  PENDING_LIFETIME_MS,
  resumePath,
  SignInRenewalNeeded,
} from './account-actions';
import { type AccountApi, AccountApiError } from './account-api';

/** An account API that asks for a recent sign-in until `fresh` is set. */
function challengingApi() {
  const state = { fresh: false, calls: 0 };
  const api: AccountApi = {
    async call() {
      state.calls += 1;
      if (!state.fresh) {
        throw new AccountApiError(401, {
          code: 'insufficient_user_authentication',
          maxAge: 300,
        });
      }
      return { status: 200, data: { ok: true } };
    },
  };
  return { api, state };
}

const actions = {
  'test.change': {
    run: async (api: AccountApi) => (await api.call('PUT', '/x')).data,
  },
};

/** A person, in the browser they start their actions from. */
const PERSON: ActionOwner = {
  subject: 'person',
  session: 'session-of-their-browser',
};
/** Another person, in their own browser. */
const OTHER: ActionOwner = {
  subject: 'other',
  session: 'session-of-another-browser',
};

/** The id a `signInAgain` answer keeps the action under. */
function idOf(url: string): string {
  const returnTo =
    new URL(url, 'https://account.example').searchParams.get('returnTo') ?? '';
  const back = new URL(returnTo, 'https://account.example').searchParams;
  return back.get('resume') ?? back.get('renewed') ?? '';
}

describe('the action runner', () => {
  it('asks the person who signed in before it runs a challenged action, and runs it once they confirm', async () => {
    const runner = createActionRunner({
      actions: {
        'test.change': {
          ...actions['test.change'],
          confirmDetail: () => 'the detail',
        },
      },
    });
    const { api, state } = challengingApi();
    const run = await runner.run(
      api,
      PERSON,
      { action: 'run', name: 'test.change', input: undefined },
      '/'
    );
    const id = idOf((run as { url: string }).url);
    state.fresh = true;
    const asked = {
      kind: 'confirm',
      id,
      name: 'test.change',
      detail: 'the detail',
    };

    // Asked as often as the page is read: only a confirmation runs it.
    expect(
      await runner.run(api, PERSON, { action: 'resume', id }, '/')
    ).toEqual(asked);
    expect(
      await runner.run(api, PERSON, { action: 'resume', id }, '/')
    ).toEqual(asked);
    expect(state.calls).toBe(1);

    const done = await runner.run(
      api,
      PERSON,
      { action: 'resume', id, confirmed: true },
      '/'
    );
    expect(done.kind).toBe('done');
    expect(state.calls).toBe(2);
  });

  it('drops a challenged action the person says no to, and no other person’s', async () => {
    const runner = createActionRunner({ actions });
    const { api, state } = challengingApi();
    const run = await runner.run(
      api,
      PERSON,
      { action: 'run', name: 'test.change', input: undefined },
      '/'
    );
    const id = idOf((run as { url: string }).url);
    state.fresh = true;

    expect(await runner.run(api, OTHER, { action: 'cancel', id }, '/')).toEqual(
      { kind: 'closed' }
    );
    expect(
      await runner.run(api, PERSON, { action: 'cancel', id }, '/')
    ).toEqual({
      kind: 'cancelled',
    });
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id, confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(state.calls).toBe(1);
  });

  it('keeps a challenged action for 10 minutes, and no longer', async () => {
    let now = 1_000_000;
    const runner = createActionRunner({ actions, now: () => now });
    const { api, state } = challengingApi();
    const run = await runner.run(
      api,
      PERSON,
      { action: 'run', name: 'test.change', input: undefined },
      '/'
    );
    expect(run.kind).toBe('signInAgain');
    const id = idOf((run as { url: string }).url);
    state.fresh = true;
    now += PENDING_LIFETIME_MS;
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id, confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(state.calls).toBe(1);
  });

  it('keeps a few actions of one person, the oldest going first, and another person’s untouched', async () => {
    const runner = createActionRunner({ actions });
    const { api, state } = challengingApi();
    const start = async (owner: ActionOwner) =>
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
    const others = await start(OTHER);
    const ids: string[] = [];
    for (let index = 0; index <= MAX_PENDING_PER_PERSON; index += 1)
      ids.push(await start(PERSON));
    state.fresh = true;
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id: ids[0] ?? '', confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(
      (
        await runner.run(
          api,
          PERSON,
          { action: 'resume', id: ids.at(-1) ?? '', confirmed: true },
          '/'
        )
      ).kind
    ).toBe('done');
    expect(
      (
        await runner.run(
          api,
          OTHER,
          { action: 'resume', id: others, confirmed: true },
          '/'
        )
      ).kind
    ).toBe('done');
  });

  it('resumes a kept action in the browser that kept it alone, across its new sign-in', async () => {
    const runner = createActionRunner({ actions });
    const { api, state } = challengingApi();
    const start = async () =>
      idOf(
        (
          (await runner.run(
            api,
            PERSON,
            { action: 'run', name: 'test.change', input: undefined },
            '/'
          )) as { url: string }
        ).url
      );
    const first = await start();
    const second = await start();
    const third = await start();
    state.fresh = true;
    // The same person's other session (a sign-in left open elsewhere) cannot
    // run it with its own fresh sign-in.
    const elsewhere: ActionOwner = {
      subject: 'person',
      session: 'session-of-another-browser',
    };
    expect(
      await runner.run(
        api,
        elsewhere,
        { action: 'resume', id: first, confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(state.calls).toBe(3);
    // Nor can a session its browser's new sign-in did not replace.
    const renewed: ActionOwner = {
      subject: 'person',
      session: 'its-new-session',
    };
    expect(
      (
        await runner.run(
          api,
          renewed,
          { action: 'resume', id: second, confirmed: true },
          '/'
        )
      ).kind
    ).toBe('closed');
    // The browser that kept it signs in again: its new session resumes it.
    runner.moveKept(PERSON.session, renewed.session);
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id: third, confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(
      (
        await runner.run(
          api,
          renewed,
          { action: 'resume', id: third, confirmed: true },
          '/'
        )
      ).kind
    ).toBe('done');
  });

  it('refuses an input over 8 KiB, before the action runs', async () => {
    const runner = createActionRunner({ actions });
    const { api, state } = challengingApi();
    const big = { note: 'x'.repeat(MAX_ACTION_INPUT_BYTES) };
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'run', name: 'test.change', input: big },
        '/'
      )
    ).toEqual({ kind: 'refused', status: 413, code: 'payload_too_large' });
    expect(state.calls).toBe(0);
  });

  it('takes a larger input of an action that says so, up to its own bound', async () => {
    const run = vi.fn(async () => 'done');
    const runner = createActionRunner({
      actions: {
        'test.large': { run, maxInputBytes: 2 * MAX_ACTION_INPUT_BYTES },
      },
    });
    const { api } = challengingApi();
    const sent = (length: number) =>
      runner.run(
        api,
        PERSON,
        {
          action: 'run',
          name: 'test.large',
          input: { note: 'x'.repeat(length) },
        },
        '/'
      );
    expect(await sent(MAX_ACTION_INPUT_BYTES)).toMatchObject({ kind: 'done' });
    expect(await sent(2 * MAX_ACTION_INPUT_BYTES)).toMatchObject({
      kind: 'refused',
      status: 413,
    });
    expect(run).toHaveBeenCalledTimes(1);
  });

  it('passes on the fields the account API refused, with their reasons', async () => {
    const fieldErrors = [{ pointer: '/fields/nickname', reason: 'too_long' }];
    const runner = createActionRunner({
      actions: {
        'test.change': {
          run: async () => {
            throw new AccountApiError(422, {
              code: 'unprocessable_content',
              fieldErrors,
            });
          },
        },
      },
    });
    const { api } = challengingApi();
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'run', name: 'test.change', input: undefined },
        '/'
      )
    ).toEqual({
      kind: 'refused',
      status: 422,
      code: 'unprocessable_content',
      name: 'test.change',
      fieldErrors,
    });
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
    const api: AccountApi = {
      call: async () => ({ status: 200, data: undefined }),
    };
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'run', name: 'test.change', input: undefined },
        '/'
      )
    ).toEqual({ kind: 'signedOut' });
  });
});

describe('an action whose answer says whether it ended the console’s refresh token (#690)', () => {
  const deciding = {
    'addressChange.confirm': {
      run: async (api: AccountApi) =>
        (await api.call('POST', '/address-change/confirm')).data,
      renewsSignIn: (data: unknown) =>
        (data as { readonly signIn: boolean }).signIn,
    },
  };
  const answering = (data: unknown): AccountApi => ({
    call: async () => ({ status: 200, data }),
  });

  it('renews the sign-in when its answer says so, and answers at once when it does not', async () => {
    const runner = createActionRunner({ actions: deciding });
    const input = {
      action: 'run',
      name: 'addressChange.confirm',
      input: undefined,
    } as const;

    const renewed = await runner.run(
      answering({ signIn: true }),
      PERSON,
      input,
      '/profile/address'
    );
    expect(renewed.kind).toBe('renewSignIn');
    expect(
      new URL(
        (renewed as { url: string }).url,
        'https://account.example'
      ).searchParams.get('returnTo')
    ).toMatch(/^\/profile\/address\?renewed=[A-Za-z0-9_-]{22}$/);
    expect(
      await runner.run(
        answering(undefined),
        PERSON,
        {
          action: 'resume',
          id: idOf((renewed as { url: string }).url),
          confirmed: true,
        },
        '/profile/address'
      )
    ).toEqual({
      kind: 'done',
      name: 'addressChange.confirm',
      data: { signIn: true },
    });

    expect(
      await runner.run(
        answering({ signIn: false }),
        PERSON,
        input,
        '/profile/address'
      )
    ).toEqual({
      kind: 'done',
      name: 'addressChange.confirm',
      data: { signIn: false },
    });
  });
});

describe('an action that ends the console’s refresh token (#685)', () => {
  const renewing = {
    'password.change': {
      input: (value: unknown) => value,
      run: async (api: AccountApi, input: unknown) =>
        (await api.call('POST', '/password/change', input)).data,
      renewsSignIn: true,
    },
  };

  it('renews the sign-in once done, then answers the kept result once, to its person alone', async () => {
    const runner = createActionRunner({ actions: renewing });
    const seen: unknown[] = [];
    const api: AccountApi = {
      async call(_method, _path, body) {
        seen.push(body);
        return { status: 204, data: undefined };
      },
    };
    const input = {
      currentPassword: 'old one',
      newPassword: 'a new and long one',
    };
    const run = await runner.run(
      api,
      PERSON,
      { action: 'run', name: 'password.change', input },
      '/security'
    );
    expect(run.kind).toBe('renewSignIn');
    const url = new URL(
      (run as { url: string }).url,
      'https://account.example'
    );
    // The console's own sign-in, with no max_age: the realm's session answers it.
    expect(url.pathname).toBe('/auth/login');
    expect(url.searchParams.has('maxAge')).toBe(false);
    // Named as a renewal's: the change ran already, whatever the resume finds.
    expect(url.searchParams.get('returnTo')).toMatch(
      /^\/security\?renewed=[A-Za-z0-9_-]{22}$/
    );
    // The passwords go nowhere but the API: not into the URL.
    expect(url.href).not.toContain('long');
    const id = idOf((run as { url: string }).url);

    // Another person cannot read it, and reading it does not spend it.
    expect(
      await runner.run(
        api,
        OTHER,
        { action: 'resume', id, confirmed: true },
        '/security'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id, confirmed: true },
        '/security'
      )
    ).toEqual({
      kind: 'done',
      name: 'password.change',
      data: undefined,
    });
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id, confirmed: true },
        '/security'
      )
    ).toEqual({
      kind: 'closed',
    });
    // The change ran once: a resume answers its result, never runs it again.
    expect(seen).toEqual([input]);
  });

  it('clears a kept action past its ten minutes within a minute, with nothing else run or kept', async () => {
    vi.useFakeTimers();
    try {
      let now = 1_000_000;
      const runner = createActionRunner({
        actions: renewing,
        now: () => now,
        newId: () => 'A'.repeat(22),
      });
      const { api } = challengingApi();
      const challenged = await runner.run(
        api,
        PERSON,
        {
          action: 'run',
          name: 'password.change',
          input: { currentPassword: 'a', newPassword: 'b' },
        },
        '/security'
      );
      expect(challenged.kind).toBe('signInAgain');
      now += PENDING_LIFETIME_MS + 1;
      // No run, no keep: the timer alone clears it.
      await vi.advanceTimersByTimeAsync(60_000);
      now -= PENDING_LIFETIME_MS;
      // Back within its time, the id finds nothing: it was cleared, not merely expired.
      expect(
        await runner.run(
          api,
          PERSON,
          { action: 'resume', id: 'A'.repeat(22), confirmed: true },
          '/'
        )
      ).toEqual({
        kind: 'closed',
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it('renews the sign-in after a challenged change too, and keeps no result of a refusal', async () => {
    let fresh = false;
    const api: AccountApi = {
      async call(_method, _path, body) {
        if (!fresh) {
          throw new AccountApiError(401, {
            code: 'insufficient_user_authentication',
            maxAge: 0,
          });
        }
        if ((body as { newPassword: string }).newPassword === 'short') {
          throw new AccountApiError(422, {
            code: 'weak_password',
            traceId: 'trace',
            reasons: ['too_short'],
          });
        }
        return { status: 204, data: undefined };
      },
    };
    const runner = createActionRunner({ actions: renewing });
    const challenged = await runner.run(
      api,
      PERSON,
      {
        action: 'run',
        name: 'password.change',
        input: {
          currentPassword: 'old one',
          newPassword: 'a new and long one',
        },
      },
      '/security'
    );
    expect(challenged.kind).toBe('signInAgain');
    expect((challenged as { url: string }).url).toContain('maxAge=0');
    fresh = true;
    const resumed = await runner.run(
      api,
      PERSON,
      {
        action: 'resume',
        id: idOf((challenged as { url: string }).url),
        confirmed: true,
      },
      '/security'
    );
    expect(resumed.kind).toBe('renewSignIn');

    const refused = await runner.run(
      api,
      PERSON,
      {
        action: 'run',
        name: 'password.change',
        input: { currentPassword: 'old one', newPassword: 'short' },
      },
      '/security'
    );
    expect(refused).toEqual({
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      traceId: 'trace',
      reasons: ['too_short'],
      name: 'password.change',
    });
  });

  it('renews the sign-in before an action that needs a token naming the browser’s session, once (#688)', async () => {
    const tokens = { named: false };
    const calls: string[] = [];
    const runner = createActionRunner({
      actions: {
        'test.keep': {
          async run(api: AccountApi) {
            if (!tokens.named) throw new SignInRenewalNeeded();
            await api.call('POST', '/kept');
            return null;
          },
        },
      },
    });
    const api: AccountApi = {
      async call(_method, path) {
        calls.push(path);
        return { status: 204, data: undefined };
      },
    };
    const run = await runner.run(
      api,
      PERSON,
      { action: 'run', name: 'test.keep', input: undefined },
      '/sessions'
    );
    // A renewal with no `max_age`, coming back to resume the kept action.
    expect(run.kind).toBe('renewSignIn');
    const url = (run as { url: string }).url;
    expect(url).not.toContain('maxAge');
    expect(
      new URL(url, 'https://account.example').searchParams.get('returnTo')
    ).toMatch(/^\/sessions\?resume=/);
    expect(calls).toEqual([]);
    // Another person cannot resume it.
    expect(
      await runner.run(
        api,
        OTHER,
        { action: 'resume', id: idOf(url), confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    // A person who signed in after it was kept is asked first.
    const resume = { action: 'resume', id: idOf(url) } as const;
    const authTime = Math.ceil(Date.now() / 1000) + 1;
    expect(
      (await runner.run(api, PERSON, resume, '/sessions', { authTime })).kind
    ).toBe('confirm');
    // As is one whose sign-in does not say when it was.
    expect((await runner.run(api, PERSON, resume, '/sessions', {})).kind).toBe(
      'confirm'
    );
    expect(calls).toEqual([]);
    tokens.named = true;
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id: idOf(url), confirmed: true },
        '/sessions'
      )
    ).toEqual({ kind: 'done', name: 'test.keep', data: null });
    expect(calls).toEqual(['/kept']);

    // A resumed run that still needs it is refused, never sent round again.
    tokens.named = false;
    const again = await runner.run(
      api,
      PERSON,
      { action: 'run', name: 'test.keep', input: undefined },
      '/sessions'
    );
    expect(
      await runner.run(
        api,
        PERSON,
        {
          action: 'resume',
          id: idOf((again as { url: string }).url),
          confirmed: true,
        },
        '/sessions'
      )
    ).toEqual({
      kind: 'refused',
      status: 409,
      code: 'sign_in_not_renewed',
      name: 'test.keep',
    });
    expect(calls).toEqual(['/kept']);
  });
});

describe('the passkeys page’s actions (#686)', () => {
  const quietApi: AccountApi = {
    call: async () => ({ status: 200, data: null }),
  };

  it('hands each action the facts of the session’s sign-in, none by default', async () => {
    const seen: unknown[] = [];
    const runner = createActionRunner({
      actions: {
        'test.read': {
          run: async (_api, _input, context) => {
            seen.push(context.signIn);
            return null;
          },
        },
      },
    });
    const input = {
      action: 'run',
      name: 'test.read',
      input: undefined,
    } as const;
    await runner.run(quietApi, PERSON, input, '/');
    await runner.run(quietApi, PERSON, input, '/', {
      authTime: 1_800_000_000,
      amr: ['pwd'],
    });
    expect(seen).toEqual([{}, { authTime: 1_800_000_000, amr: ['pwd'] }]);
  });

  it('answers a recent sign-in the console asks for as the account API’s challenge', async () => {
    let fresh = false;
    const runner = createActionRunner({
      actions: {
        'test.rename': {
          run: async () => {
            if (!fresh) throw new FreshSignInNeeded(0);
            return { renamed: true };
          },
        },
      },
    });
    const run = await runner.run(
      quietApi,
      PERSON,
      { action: 'run', name: 'test.rename', input: undefined },
      '/security/passkeys'
    );
    expect(run.kind).toBe('signInAgain');
    const url = new URL(
      (run as { url: string }).url,
      'https://account.example'
    );
    expect(url.searchParams.get('maxAge')).toBe('0');
    expect(url.searchParams.get('returnTo')).toMatch(
      /^\/security\/passkeys\?resume=/
    );
    fresh = true;
    expect(
      await runner.run(
        quietApi,
        PERSON,
        { action: 'resume', id: idOf(url.href), confirmed: true },
        '/'
      )
    ).toEqual({ kind: 'done', name: 'test.rename', data: { renamed: true } });
  });

  it('answers a refusal of the console’s own as one of the account API’s', async () => {
    const runner = createActionRunner({
      actions: {
        'test.add': {
          run: async () => {
            throw new ActionRefused(409, 'passkeys_unavailable');
          },
        },
      },
    });
    expect(
      await runner.run(
        quietApi,
        PERSON,
        { action: 'run', name: 'test.add', input: undefined },
        '/'
      )
    ).toEqual({
      kind: 'refused',
      status: 409,
      code: 'passkeys_unavailable',
      name: 'test.add',
    });
  });

  it('sends the person to the realm’s passkey set-up, and keeps the result for them alone, once', async () => {
    const runner = createActionRunner({
      actions: {
        'test.add': {
          run: async () => ({ known: [] }),
          setUp: () => ({ kind: 'passkey' }),
        },
      },
    });
    const run = await runner.run(
      quietApi,
      PERSON,
      { action: 'run', name: 'test.add', input: undefined },
      '/security/passkeys'
    );
    expect(run.kind).toBe('setUpPasskey');
    const url = new URL(
      (run as { url: string }).url,
      'https://account.example'
    );
    expect(url.pathname).toBe('/auth/login');
    expect(url.searchParams.get('action')).toBe('setup_passkey');
    expect(url.searchParams.has('maxAge')).toBe(false);
    expect(url.searchParams.get('returnTo')).toMatch(
      /^\/security\/passkeys\?renewed=/
    );
    const id = idOf(url.href);
    expect(
      await runner.run(
        quietApi,
        OTHER,
        { action: 'resume', id, confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(
      await runner.run(
        quietApi,
        PERSON,
        { action: 'resume', id, confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'done',
      name: 'test.add',
      data: { known: [] },
    });
    expect(
      await runner.run(
        quietApi,
        PERSON,
        { action: 'resume', id, confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
  });
});

describe('a set-up the realm’s pages do (#1507)', () => {
  const quietApi: AccountApi = {
    call: async () => ({ status: 200, data: null }),
  };
  const run = (name: string) =>
    ({ action: 'run', name, input: undefined }) as const;
  const linking = (options: { readonly now?: () => number } = {}) =>
    createActionRunner({
      ...options,
      actions: {
        'test.link': {
          run: async () => ({ provider: 'oidc_work' }),
          setUp: (data) => ({
            kind: 'provider',
            provider: (data as { readonly provider: string }).provider,
          }),
        },
        'test.wallet': {
          run: async () => ({}),
          setUp: () => ({ kind: 'wallet' }),
        },
        'test.plain': { run: async () => ({}) },
      },
    });

  it('links from what the action returned, through the console’s sign-in', async () => {
    const runner = linking();
    for (const [name, parameter, value] of [
      ['test.link', 'link', 'oidc_work'],
      ['test.wallet', 'action', 'link_wallet'],
    ] as const) {
      const asked = await runner.run(
        quietApi,
        PERSON,
        run(name),
        '/security/linked-sign-ins'
      );
      expect(asked.kind).toBe('link');
      const url = new URL(
        (asked as { url: string }).url,
        'https://account.example'
      );
      expect(url.pathname).toBe('/auth/login');
      expect(url.searchParams.get(parameter)).toBe(value);
      expect(url.searchParams.get('returnTo')).toMatch(
        /^\/security\/linked-sign-ins\?renewed=/
      );
    }
  });

  it('names the page the session’s last one left, while it is kept, and to that session alone', async () => {
    let now = 1_000;
    const runner = linking({ now: () => now });
    expect(runner.setUpReturn(PERSON.session)).toBeUndefined();
    await runner.run(quietApi, PERSON, run('test.plain'), '/profile');
    expect(runner.setUpReturn(PERSON.session)).toBeUndefined();
    await runner.run(
      quietApi,
      PERSON,
      run('test.link'),
      '/security/linked-sign-ins'
    );
    const last = await runner.run(
      quietApi,
      PERSON,
      run('test.wallet'),
      '/security?from=wallet'
    );
    const path = new URL(
      (last as { url: string }).url,
      'https://account.example'
    ).searchParams.get('returnTo');
    expect(path).toMatch(/^\/security\?from=wallet&renewed=/);
    expect(runner.setUpReturn(PERSON.session)).toBe(path);
    expect(runner.setUpReturn('another-session')).toBeUndefined();
    now += 24 * 3_600_000;
    expect(runner.setUpReturn(PERSON.session)).toBeUndefined();
  });

  it('never comes back to another host, however the path is written', () => {
    expect(resumePath('/.//evil.example/x', 'id', 'renewed')).toBe(
      '/evil.example/x?renewed=id'
    );
  });
});

describe('the authenticator app page’s actions (#687)', () => {
  it('refuses an action whose input would be stale after a new sign-in, and keeps nothing of it', async () => {
    const { api, state } = challengingApi();
    let newIds = 0;
    const runner = createActionRunner({
      actions: {
        'test.confirm': {
          input: (value: unknown) => value,
          run: async (called: AccountApi, input: unknown) =>
            (await called.call('POST', '/confirm', input)).data,
          refusedOnChallenge: true,
        },
        'test.console': {
          input: (value: unknown) => value,
          run: async () => {
            throw new FreshSignInNeeded(300);
          },
          refusedOnChallenge: true,
        },
      },
      newId: () => {
        newIds += 1;
        return 'A'.repeat(22);
      },
    });
    for (const name of ['test.confirm', 'test.console']) {
      expect(
        await runner.run(
          api,
          PERSON,
          { action: 'run', name, input: { code: '123456' } },
          '/'
        )
      ).toEqual({
        kind: 'refused',
        status: 401,
        code: 'insufficient_user_authentication',
        name,
      });
    }
    expect(state.calls).toBe(1);
    // Nothing was kept under any id, so nothing can be resumed with the code.
    expect(newIds).toBe(0);
    state.fresh = true;
    expect(
      await runner.run(
        api,
        PERSON,
        { action: 'resume', id: 'A'.repeat(22), confirmed: true },
        '/'
      )
    ).toEqual({
      kind: 'closed',
    });
    expect(state.calls).toBe(1);
  });
});

describe('an action whose answer is shown once, on a page of its own (#1838)', () => {
  const PAGE = '/security/once';
  const onceActions = {
    ...actions,
    'test.once': { ...actions['test.change'], page: PAGE },
  };
  /** The page a sign-in's URL comes back to. */
  const backOf = (url: string) =>
    new URL(
      new URL(url, 'https://account.example').searchParams.get('returnTo') ??
        '',
      'https://account.example'
    );
  async function challenged(returnTo: string, name = 'test.once') {
    const runner = createActionRunner({ actions: onceActions });
    const { api, state } = challengingApi();
    const run = await runner.run(
      api,
      PERSON,
      { action: 'run', name, input: undefined },
      returnTo
    );
    const { url } = run as { readonly url: string };
    return { runner, api, state, back: backOf(url), id: idOf(url) };
  }

  it('comes back from the sign-in to that page, whatever page posted it', async () => {
    const elsewhere = await challenged('/profile?tab=name');
    expect(`${elsewhere.back.pathname}${elsewhere.back.search}`).toBe(
      `${PAGE}?resume=${elsewhere.id}`
    );
    // From the page itself, its query comes back too.
    const there = await challenged(`${PAGE}?lang=en`);
    expect(`${there.back.pathname}${there.back.search}`).toBe(
      `${PAGE}?lang=en&resume=${there.id}`
    );
    // An action with no page of its own comes back to where it was posted.
    const plain = await challenged('/profile?tab=name', 'test.change');
    expect(plain.back.pathname).toBe('/profile');
  });

  it('comes back to that page from a renewal of the sign-in too', async () => {
    const runner = createActionRunner({
      actions: {
        'test.renewed-first': {
          run: async () => {
            throw new SignInRenewalNeeded();
          },
          page: PAGE,
        },
      },
    });
    const { api } = challengingApi();
    const run = await runner.run(
      api,
      PERSON,
      { action: 'run', name: 'test.renewed-first', input: undefined },
      '/'
    );
    expect(run.kind).toBe('renewSignIn');
    expect(backOf((run as { url: string }).url).pathname).toBe(PAGE);
  });

  it('runs and asks nothing on another page, but leads to its own, where it is asked about and run once', async () => {
    const { runner, api, state, id } = await challenged('/');
    state.fresh = true;
    const openPage = { kind: 'openPage', url: `${PAGE}?resume=${id}` };
    // Confirmed or not: the person's word on another page runs nothing.
    for (const confirmed of [{}, { confirmed: true } as const]) {
      expect(
        await runner.run(
          api,
          PERSON,
          { action: 'resume', id, ...confirmed },
          '/'
        )
      ).toEqual(openPage);
    }
    expect(state.calls).toBe(1);

    expect(
      await runner.run(api, PERSON, { action: 'resume', id }, `${PAGE}?lang=en`)
    ).toEqual({
      kind: 'confirm',
      id,
      name: 'test.once',
      page: `${PAGE}?resume=${id}`,
    });
    const done = await runner.run(
      api,
      PERSON,
      { action: 'resume', id, confirmed: true },
      PAGE
    );
    expect(done.kind).toBe('done');
    expect(state.calls).toBe(2);
  });

  it('names its page to its own person and browser alone, and can be dropped from any page', async () => {
    const { runner, api, id } = await challenged('/');
    expect(await runner.run(api, OTHER, { action: 'resume', id }, '/')).toEqual(
      { kind: 'closed' }
    );
    expect(
      await runner.run(api, PERSON, { action: 'cancel', id }, '/')
    ).toEqual({ kind: 'cancelled' });
  });
});

describe('an action whose operation needs the person’s passkey (#1665)', () => {
  const APPROVAL = '7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e';
  const REALM = 'https://id.example';
  const LIFETIME_MS = 5 * 60_000;
  const START = Date.parse('2027-01-02T10:00:00Z');
  const START_RUN = {
    action: 'run',
    name: 'test.marked',
    input: { key: 'k' },
  } as const;

  type Answer = () => unknown;
  const refusal =
    (status: number, code?: string): Answer =>
    () => {
      throw new AccountApiError(status, code === undefined ? {} : { code });
    };
  const noAnswer: Answer = () => {
    throw new TypeError('fetch failed');
  };

  /** A runner whose clock the test sets, and an API that answers `/approvals` as the test says. */
  function setUp(filed: Readonly<Record<string, unknown>> = {}) {
    const state = {
      now: START,
      calls: [] as string[],
      /** How often the operation was called with the approval. */
      approvedCalls: 0,
      file: (() => ({
        id: APPROVAL,
        status: 'pending',
        approvalUrl: `${REALM}/approve/${APPROVAL}`,
        expiresAt: new Date(START + LIFETIME_MS).toISOString(),
        ...filed,
      })) as Answer,
      read: (() => ({ id: APPROVAL, status: 'pending' })) as Answer,
      withdraw: (() => undefined) as Answer,
      change: (() => 'changed') as Answer,
    };
    const api: AccountApi = {
      async call(method, path, body, options) {
        state.calls.push(`${method} ${path}`);
        if (options?.approval === APPROVAL) state.approvedCalls += 1;
        const answer =
          path === '/approvals'
            ? state.file
            : path === `/approvals/${APPROVAL}`
              ? method === 'GET'
                ? state.read
                : state.withdraw
              : options?.approval === APPROVAL
                ? state.change
                : refusal(403, 'approval_required');
        if (path === '/approvals')
          expect(body).toEqual({
            operation: 'account.test',
            body: { key: 'k' },
          });
        return { status: 200, data: answer() };
      },
    };
    const runner = createActionRunner({
      now: () => state.now,
      realmOrigin: REALM,
      actions: {
        'test.marked': {
          input: (value) => value,
          approval: (body) => ({
            operation: 'account.test',
            body: body as Readonly<Record<string, unknown>>,
          }),
          run: async (api, body, { approval }) =>
            (await api.call('PUT', '/marked', body, { approval })).data,
        },
      },
    });
    const run = (input: Parameters<typeof runner.run>[2], owner = PERSON) =>
      runner.run(api, owner, input, '/');
    const start = async () => {
      const asked = await run(START_RUN);
      if (asked.kind !== 'approve') throw new Error(asked.kind);
      return asked.id;
    };
    return { state, runner, run, start };
  }

  const refused = (status: number, code: string) => ({
    kind: 'refused',
    status,
    code,
    name: 'test.marked',
  });

  it.each([
    { approvalUrl: `https://elsewhere.example/approve/${APPROVAL}` },
    { approvalUrl: `http://id.example/approve/${APPROVAL}` },
    { approvalUrl: `https://id.example@elsewhere.example/` },
    { approvalUrl: `https://someone:else@id.example/approve/${APPROVAL}` },
    { approvalUrl: `blob:${REALM}/${APPROVAL}` },
    { approvalUrl: 'javascript:alert(1)' },
    { approvalUrl: `/approve/${APPROVAL}` },
    { approvalUrl: undefined },
    { id: '../sessions' },
    { status: 'approved' },
    { expiresAt: 'soon' },
  ])('sends the person nowhere on a filed approval with %j', async (filed) => {
    const { run } = setUp(filed);
    expect(await run(START_RUN)).toEqual(refused(502, 'approval_unavailable'));
  });

  it('says why no approval could be filed, and that nothing changed when nothing answered', async () => {
    const { state, run } = setUp();
    for (const [file, answer] of [
      [refusal(409, 'passkey_required'), refused(409, 'passkey_required')],
      [
        refusal(403, 'account_not_verified'),
        refused(403, 'account_not_verified'),
      ],
      [refusal(502), refused(502, 'approval_unavailable')],
      [noAnswer, refused(502, 'approval_unavailable')],
      [refusal(401), { kind: 'signedOut' }],
    ] as const) {
      state.file = file;
      expect(await run(START_RUN)).toEqual(answer);
    }
  });

  it('asks for no approval on behalf of an action that declares none', async () => {
    const call = vi.fn(async () => {
      throw new AccountApiError(403, { code: 'approval_required' });
    });
    const runner = createActionRunner({ actions, realmOrigin: REALM });
    expect(
      await runner.run(
        { call },
        PERSON,
        { action: 'run', name: 'test.change', input: undefined },
        '/'
      )
    ).toMatchObject({ kind: 'refused', code: 'approval_required' });
    expect(call).toHaveBeenCalledTimes(1);
  });

  it('goes on waiting through reads that say nothing, until the approval’s end', async () => {
    const { state, run, start } = setUp();
    const id = await start();
    for (const read of [refusal(503), refusal(429, 'rate_limited'), noAnswer]) {
      state.read = read;
      expect(await run({ action: 'resume', id })).toMatchObject({
        kind: 'approve',
        id,
      });
    }
    state.now += LIFETIME_MS;
    expect(await run({ action: 'resume', id })).toEqual(
      refused(410, 'approval_expired')
    );
    expect(await run({ action: 'resume', id })).toEqual({ kind: 'closed' });
    expect(state.approvedCalls).toBe(0);
  });

  it.each([
    [refusal(404, 'not_found'), refused(410, 'approval_expired')],
    [
      () => ({ id: APPROVAL, status: 'withdrawn' }),
      refused(410, 'approval_expired'),
    ],
    [() => ({ id: APPROVAL, status: 'used' }), refused(409, 'approval_used')],
    [() => ({ id: APPROVAL }), refused(502, 'approval_unavailable')],
    [
      () => ({ id: PERSON.subject, status: 'approved' }),
      refused(502, 'approval_unavailable'),
    ],
    [refusal(403, 'forbidden'), refused(403, 'forbidden')],
    [refusal(401, 'invalid_token'), { kind: 'signedOut' }],
  ])('drops the action, unrun, on answer %#', async (read, answer) => {
    const { state, run, start } = setUp();
    const id = await start();
    state.read = read;
    expect(await run({ action: 'resume', id })).toEqual(answer);
    expect(await run({ action: 'resume', id })).toEqual({ kind: 'closed' });
    expect(state.approvedCalls).toBe(0);
  });

  it('does not run an action called off, or taken over by a new sign-in, while the API was asked', async () => {
    const { state, runner, run, start } = setUp();
    state.read = () => ({ id: APPROVAL, status: 'approved' });
    const first = await start();
    const answers = await Promise.all([
      run({ action: 'resume', id: first }),
      run({ action: 'cancel', id: first }),
    ]);
    expect(answers).toEqual([{ kind: 'closed' }, { kind: 'cancelled' }]);

    const second = await start();
    const moved = { ...PERSON, session: 'its-new-session' };
    const asked = run({ action: 'resume', id: second });
    runner.moveKept(PERSON.session, moved.session);
    expect(await asked).toEqual({ kind: 'closed' });
    expect(state.approvedCalls).toBe(0);
    expect(await run({ action: 'resume', id: second }, moved)).toEqual({
      kind: 'done',
      name: 'test.marked',
      data: 'changed',
    });
  });

  it('calls the action off even when the approval cannot be taken back', async () => {
    const { state, run, start } = setUp();
    state.withdraw = noAnswer;
    const id = await start();
    expect(await run({ action: 'cancel', id })).toEqual({ kind: 'cancelled' });
    expect(state.calls.at(-1)).toBe(`DELETE /approvals/${APPROVAL}`);
    expect(await run({ action: 'resume', id })).toEqual({ kind: 'closed' });
  });

  it('keeps nothing of the action a minute past its approval’s end', async () => {
    const { state, run, start } = setUp();
    const id = await start();
    state.now += LIFETIME_MS + 60_000;
    const calls = state.calls.length;
    expect(await run({ action: 'resume', id })).toEqual({ kind: 'closed' });
    expect(state.calls).toHaveLength(calls);
  });

  it('keeps a given approval through a renewal of the sign-in, and no longer than it lasts', async () => {
    const { state, run, start } = setUp();
    state.read = () => ({ id: APPROVAL, status: 'approved' });
    const waiting = async (error: Error) => {
      const id = await start();
      state.change = () => {
        throw error;
      };
      const answer = await run({ action: 'resume', id });
      state.change = () => 'changed';
      return { kind: answer.kind, id: idOf((answer as { url: string }).url) };
    };
    const renewal = await waiting(new SignInRenewalNeeded());
    expect(renewal.kind).toBe('renewSignIn');
    expect(
      await run({ action: 'resume', id: renewal.id, confirmed: true })
    ).toMatchObject({ kind: 'done' });

    const challenged = await waiting(new FreshSignInNeeded(0));
    expect(challenged.kind).toBe('signInAgain');
    expect(state.approvedCalls).toBe(3);
    state.now += LIFETIME_MS;
    expect(
      await run({ action: 'resume', id: challenged.id, confirmed: true })
    ).toEqual(refused(410, 'approval_expired'));
    expect(state.approvedCalls).toBe(3);
  });
});

describe('the page’s post', () => {
  it('takes a run with a dotted name, or a resume with an id the console made', () => {
    expect(
      actionInputOf({ action: 'run', name: 'password.change', input: { a: 1 } })
    ).toEqual({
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
      { action: 'cancel' },
      { action: 'other' },
    ]) {
      expect(actionInputOf(body), JSON.stringify(body)).toBeUndefined();
    }
  });

  it('comes back to its page with the kept action named', () => {
    expect(resumePath('/security?tab=password', 'abc')).toBe(
      '/security?tab=password&resume=abc'
    );
    expect(resumePath('/security?resume=old', 'new')).toBe(
      '/security?resume=new'
    );
    expect(resumePath('/security?resume=old', 'new', 'renewed')).toBe(
      '/security?renewed=new'
    );
    expect(resumePath('/security?renewed=old', 'new')).toBe(
      '/security?resume=new'
    );
  });
});

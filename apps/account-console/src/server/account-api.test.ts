import type { Session } from '@qauth-labs/node';
import { describe, expect, it } from 'vitest';

import { AccountApiError, accountApiOf } from './account-api';

/** A session whose `fetch` answers `response` and records what it was asked. */
function sessionAnswering(response: Response) {
  const calls: { url: string; init: RequestInit | undefined }[] = [];
  const session = {
    fetch: async (url: string | URL, init?: RequestInit) => {
      calls.push({ url: String(url), init });
      return response.clone();
    },
  } as unknown as Session;
  return { session, calls };
}

const problem = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/problem+json', ...headers },
  });

describe('the account API, as the console calls it', () => {
  it('sends JSON under its base path and reads JSON back', async () => {
    const { session, calls } = sessionAnswering(
      new Response(JSON.stringify({ ok: true }), { status: 200 })
    );
    const api = accountApiOf(session, 'https://id.example/account/v1-rc.1');
    expect(await api.call('PUT', '/profile', { name: 'A' })).toEqual({
      status: 200,
      data: { ok: true },
    });
    expect(calls[0]?.url).toBe('https://id.example/account/v1-rc.1/profile');
    expect(calls[0]?.init?.method).toBe('PUT');
    expect(calls[0]?.init?.body).toBe('{"name":"A"}');
    expect(calls[0]?.init?.redirect).toBe('manual');
  });

  it('names the approval of a call in its header, and sends nothing that is no approval’s id (#1665)', async () => {
    const { session, calls } = sessionAnswering(
      new Response(null, { status: 204 })
    );
    const api = accountApiOf(session, 'https://id.example/account/v1-rc.1');
    const approval = '7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e';
    await api.call('DELETE', '/agents/1', undefined, { approval });
    await api.call('DELETE', '/agents/1');
    const sent = calls.map(({ init }) =>
      new Headers(init?.headers).get('qauth-approval')
    );
    expect(sent).toEqual([approval, null]);
    for (const odd of ['', 'approved', `${approval}\r\nx: y`]) {
      await expect(
        api.call('DELETE', '/agents/1', undefined, { approval: odd }),
        odd
      ).rejects.toThrow(TypeError);
    }
    expect(calls).toHaveLength(2);
  });

  it('reads an empty answer as no data', async () => {
    const { session } = sessionAnswering(new Response(null, { status: 204 }));
    const api = accountApiOf(session, 'https://id.example/account/v1-rc.1');
    expect(await api.call('DELETE', '/passkeys/1')).toEqual({
      status: 204,
      data: undefined,
    });
  });

  it('refuses a path that leaves the base path', async () => {
    const { session, calls } = sessionAnswering(
      new Response(null, { status: 204 })
    );
    const api = accountApiOf(session, 'https://id.example/account/v1-rc.1');
    await expect(api.call('GET', '//attacker.example/x')).rejects.toThrow(
      TypeError
    );
    await expect(api.call('GET', 'profile')).rejects.toThrow(TypeError);
    expect(calls).toEqual([]);
  });

  it('never leaves the API’s base path, however the path is written', async () => {
    const { session, calls } = sessionAnswering(
      new Response(null, { status: 204 })
    );
    const api = accountApiOf(session, 'https://id.example/account/v1-rc.1');
    for (const path of [
      '/../admin/v1-rc.0/realms',
      '/sessions/..',
      '/sessions/%2e%2e/x',
      '/sessions/%2E%2E',
      '/./profile',
      '/sessions/a%2Fb',
      '/sessions/a%5Cb',
      '/sessions/a\\b',
      '/sessions/%zz',
    ]) {
      await expect(api.call('GET', path), path).rejects.toThrow(TypeError);
    }
    expect(calls).toEqual([]);
    await api.call('GET', '/sessions/abc%20def?cursor=..%2F');
    expect(calls[0]?.url).toBe(
      'https://id.example/account/v1-rc.1/sessions/abc%20def?cursor=..%2F'
    );
  });

  it('reads the fresh-authentication challenge from the problem, or from the header alone', async () => {
    for (const response of [
      problem(401, {
        code: 'insufficient_user_authentication',
        trace_id: 't-1',
        max_age: 0,
      }),
      problem(
        401,
        { code: 'insufficient_user_authentication', trace_id: 't-1' },
        {
          'www-authenticate':
            'Bearer error="insufficient_user_authentication", max_age="0"',
        }
      ),
    ]) {
      const { session } = sessionAnswering(response);
      const error = await accountApiOf(
        session,
        'https://id.example/account/v1-rc.1'
      )
        .call('POST', '/password')
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(AccountApiError);
      expect(error).toMatchObject({
        status: 401,
        code: 'insufficient_user_authentication',
      });
      expect((error as AccountApiError).maxAge).toBe(0);
      expect((error as AccountApiError).traceId).toBe('t-1');
      expect((error as AccountApiError).isFreshAuthenticationChallenge).toBe(
        true
      );
    }
  });

  it('reads a weak password’s reasons, and only a short list of reason codes', async () => {
    const reasonsOf = async (reasons: unknown) => {
      const { session } = sessionAnswering(
        problem(422, { code: 'weak_password', trace_id: 'trace', reasons })
      );
      const api = accountApiOf(session, 'https://id.example/account/v1-rc.1');
      const error = await api
        .call('POST', '/password/change', {})
        .catch((caught) => caught);
      expect(error).toBeInstanceOf(AccountApiError);
      return (error as AccountApiError).reasons;
    };
    expect(await reasonsOf(['too_short', 'breached'])).toEqual([
      'too_short',
      'breached',
    ]);
    expect(await reasonsOf(['too_short', 'too_short'])).toEqual(['too_short']);
    // A code the console does not know yet still passes: the page says nothing of it.
    expect(await reasonsOf(['a_later_reason'])).toEqual(['a_later_reason']);
    for (const odd of [
      [],
      'too_short',
      ['Too short'],
      ['<b>x</b>'],
      [1],
      Array.from({ length: 9 }, (_, index) => `r${index}`),
    ]) {
      expect(await reasonsOf(odd), JSON.stringify(odd)).toBeUndefined();
    }
  });

  it('reads the fields a refusal names with their reasons, and no text of the API', async () => {
    const fieldErrorsOf = async (errors: unknown) => {
      const { session } = sessionAnswering(
        problem(422, { code: 'unprocessable_content', errors })
      );
      const api = accountApiOf(session, 'https://id.example/account/v1-rc.1');
      const error = await api
        .call('PATCH', '/profile', {})
        .catch((caught) => caught);
      expect(error).toBeInstanceOf(AccountApiError);
      return (error as AccountApiError).fieldErrors;
    };
    const named = (at: number) => ({
      pointer: `/fields/detail${at}`,
      reason: 'too_long',
    });
    expect(
      await fieldErrorsOf([{ ...named(0), message: 'must be shorter' }])
    ).toEqual([named(0)]);
    // An entry with no reason, or an odd one, is left out; so is what is past the contract's 64.
    expect(
      await fieldErrorsOf([
        { pointer: '/fields/a', message: 'no reason' },
        { pointer: '/fields/b', reason: '<b>x</b>' },
        { pointer: 3, reason: 'too_long' },
        null,
        named(1),
      ])
    ).toEqual([named(1)]);
    expect(
      await fieldErrorsOf(Array.from({ length: 70 }, (_, at) => named(at)))
    ).toHaveLength(64);
    for (const odd of [undefined, [], 'too_long', { 0: named(0) }]) {
      expect(await fieldErrorsOf(odd), JSON.stringify(odd)).toBeUndefined();
    }
  });

  it('reads a refusal with no problem document by its status alone', async () => {
    const { session } = sessionAnswering(
      new Response('<html>bad gateway</html>', { status: 502 })
    );
    const error = (await accountApiOf(
      session,
      'https://id.example/account/v1-rc.1'
    )
      .call('GET', '/profile')
      .catch((caught: unknown) => caught)) as AccountApiError;
    expect(error).toBeInstanceOf(AccountApiError);
    expect(error.status).toBe(502);
    expect(error.code).toBeUndefined();
    expect(error.isFreshAuthenticationChallenge).toBe(false);
  });
});

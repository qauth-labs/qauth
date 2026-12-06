import { describe, expect, it } from 'vitest';

import { CookieJar, formBody, parseForms } from './browser';

describe('CookieJar', () => {
  it('keeps what each Set-Cookie sets, and drops what one expires', () => {
    const jar = new CookieJar();
    jar.storeAll(['__Host-qauth_session=abc; Path=/; Secure; HttpOnly', 'other=1; Max-Age=60']);
    expect(jar.header()).toBe('__Host-qauth_session=abc; other=1');
    jar.store('other=; Max-Age=0');
    jar.store('__Host-qauth_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT');
    expect(jar.header()).toBeUndefined();
    expect(jar.names()).toEqual([]);
  });

  it('takes an answer with no Set-Cookie', () => {
    const jar = new CookieJar();
    jar.storeAll(undefined);
    expect(jar.header()).toBeUndefined();
  });
});

describe('parseForms and formBody', () => {
  const page = `
    <form method="post" action="/ui/login?x=1&amp;y=2">
      <input type="hidden" name="interaction" value="i-1">
      <input type="email" name="email">
      <input type="password" name="password">
      <input type="checkbox" name="remember">
      <button type="submit" name="action" value="sign-in">Sign in</button>
    </form>`;

  it('reads the action, inputs and buttons as rendered', () => {
    const [form] = parseForms(page);
    expect(form?.action).toBe('/ui/login?x=1&y=2');
    expect(form?.method).toBe('post');
    expect(form?.inputs.map((input) => input.name)).toEqual(['interaction', 'email', 'password']);
    expect(form?.buttons).toEqual([{ name: 'action', value: 'sign-in' }]);
  });

  it('sends every input, the fields given and the chosen button', () => {
    const [form] = parseForms(page);
    if (form === undefined) throw new Error('no form');
    const body = formBody(
      form,
      { email: 'a@example.com', password: 'p' },
      { name: 'action', value: 'sign-in' }
    );
    expect(body.toString()).toBe('interaction=i-1&email=a%40example.com&password=p&action=sign-in');
    expect(() => formBody(form, {}, { name: 'decision', value: 'allow' })).toThrow(
      /no decision=allow button/
    );
  });
});

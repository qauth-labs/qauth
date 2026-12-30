import { describe, expect, it } from 'vitest';

import { CookieJar, formBody, parseForms, refreshTarget } from './browser';

describe('CookieJar', () => {
  it('keeps what each Set-Cookie sets, and drops what one expires', () => {
    const jar = new CookieJar();
    jar.storeAll([
      '__Host-qauth_session=abc; Path=/; Secure; HttpOnly',
      'other=1; Max-Age=60',
    ]);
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
  // As the ceremony app renders its consent form.
  const page = `
    <form method="post" action="/interaction/v1-rc.0/i-1/answer?x=1&amp;y=2">
      <input type="hidden" name="type" value="urn:qauth:ia:consent:v1-rc.0"/>
      <input type="hidden" name="csrf" value="c-1"/>
      <input type="text" readOnly="" hidden=""/>
      <input type="checkbox" name="remember" checked="" value="true"/>
      <input type="checkbox" name="other" value="1"/>
      <button type="submit" name="decision" value="deny">Deny</button>
      <button type="submit" name="decision" value="allow">Allow</button>
    </form>`;

  it('reads the action, inputs and buttons as rendered', () => {
    const [form] = parseForms(page);
    expect(form?.action).toBe('/interaction/v1-rc.0/i-1/answer?x=1&y=2');
    expect(form?.method).toBe('post');
    expect(form?.inputs.map((input) => input.name)).toEqual([
      'type',
      'csrf',
      'remember',
    ]);
    expect(form?.buttons).toEqual([
      { name: 'decision', value: 'deny' },
      { name: 'decision', value: 'allow' },
    ]);
  });

  it('sends every input, the fields given and the chosen button', () => {
    const [form] = parseForms(page);
    if (form === undefined) throw new Error('no form');
    const body = formBody(
      form,
      { csrf: 'c-2', extra: 'e' },
      { name: 'decision', value: 'allow' }
    );
    expect(body.toString()).toBe(
      'type=urn%3Aqauth%3Aia%3Aconsent%3Av1-rc.0&csrf=c-2&remember=true&extra=e&decision=allow'
    );
    expect(() =>
      formBody(form, {}, { name: 'action', value: 'sign-in' })
    ).toThrow(/no action=sign-in button/);
  });
});

describe('refreshTarget', () => {
  it('reads where a page leads by itself', () => {
    expect(
      refreshTarget(
        '<meta charset="utf-8" /><meta http-equiv="refresh" content="0; url=https://app.example/cb?code=a&amp;state=b" />'
      )
    ).toBe('https://app.example/cb?code=a&state=b');
  });

  it('is undefined for a page that leads nowhere', () => {
    expect(
      refreshTarget('<meta charset="utf-8" /><p>Stay</p>')
    ).toBeUndefined();
  });
});

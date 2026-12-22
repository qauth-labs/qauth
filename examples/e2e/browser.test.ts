import { describe, expect, it } from 'vitest';

import { answerPage, refreshTarget } from './browser.js';

const user = { email: 'a@example.com', password: 'a password & more' };
const ACTION = `/interaction/v1-rc.0/${'i'.repeat(43)}/answer`;

/** A form of a ceremony page: the hidden step name and CSRF value, then its own fields. */
function form(step: string, inner: string): string {
  return (
    `<form method="post" action="${ACTION}">` +
    `<input type="hidden" name="type" value="urn:qauth:ia:${step}:v1-rc.0"/>` +
    `<input type="hidden" name="csrf" value="c&amp;1"/>${inner}</form>`
  );
}

describe('answerPage', () => {
  it('types the address in the identifier form, not in the path forms beside it', () => {
    const html =
      form('register', '<button type="submit">Create account</button>') +
      form('identifier', '<input type="email" name="login_hint" value=""/>');
    const answer = answerPage(html, user);
    expect(answer?.page).toBe('identifier');
    expect(answer?.action).toBe(ACTION);
    expect(Object.fromEntries(answer?.body ?? [])).toEqual({
      type: 'urn:qauth:ia:identifier:v1-rc.0',
      csrf: 'c&1',
      login_hint: user.email,
    });
  });

  it('types the password, though a "Not you?" form names the identifier step', () => {
    const html =
      form('identifier', '<button type="submit">Not you?</button>') +
      form('password', '<input type="password" name="password"/>');
    const answer = answerPage(html, user);
    expect(answer?.page).toBe('password');
    expect(answer?.body.get('password')).toBe(user.password);
  });

  it('presses Allow and leaves "Remember this decision" as the page ticked it', () => {
    const buttons =
      '<button type="submit" name="decision" value="deny">Deny</button>' +
      '<button type="submit" name="decision" value="allow">Allow</button>';
    const ticked = answerPage(
      form('consent', `<input type="checkbox" name="remember" value="true" checked=""/>${buttons}`),
      user
    );
    expect(ticked?.page).toBe('consent');
    expect(ticked?.body.getAll('decision')).toEqual(['allow']);
    expect(ticked?.body.get('remember')).toBe('true');
    const unticked = answerPage(
      form('consent', `<input type="checkbox" name="remember" value="true"/>${buttons}`),
      user
    );
    expect(unticked?.body.has('remember')).toBe(false);
  });

  it('answers no page that asks for something else', () => {
    expect(answerPage(form('totp', '<input name="code"/>'), user)).toBeUndefined();
    expect(answerPage('<h1>This sign-in has ended</h1>', user)).toBeUndefined();
  });
});

describe('refreshTarget', () => {
  it('reads where the page that leaves the realm sends the browser', () => {
    expect(
      refreshTarget(
        '<meta charset="utf-8" /><meta http-equiv="refresh" content="0; url=http://localhost:4001/callback?code=c&amp;state=s" />'
      )
    ).toBe('http://localhost:4001/callback?code=c&state=s');
    expect(refreshTarget('<meta charset="utf-8" />')).toBeUndefined();
  });
});

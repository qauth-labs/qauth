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
  it('types the address in the identifier form, not in the path forms beside it', async () => {
    const html =
      form('register', '<button type="submit">Create account</button>') +
      form('identifier', '<input type="email" name="login_hint" value=""/>');
    const answer = await answerPage(html, user);
    expect(answer?.page).toBe('identifier');
    expect(answer?.action).toBe(ACTION);
    expect(Object.fromEntries(answer?.body ?? [])).toEqual({
      type: 'urn:qauth:ia:identifier:v1-rc.0',
      csrf: 'c&1',
      login_hint: user.email,
    });
  });

  it('types the password, though a "Not you?" form names the identifier step', async () => {
    const html =
      form('identifier', '<button type="submit">Not you?</button>') +
      form('password', '<input type="password" name="password"/>');
    const answer = await answerPage(html, user);
    expect(answer?.page).toBe('password');
    expect(answer?.body.get('password')).toBe(user.password);
  });

  it('presses Allow and leaves "Remember this decision" as the page ticked it', async () => {
    const buttons =
      '<button type="submit" name="decision" value="deny">Deny</button>' +
      '<button type="submit" name="decision" value="allow">Allow</button>';
    const ticked = await answerPage(
      form(
        'consent',
        `<input type="checkbox" name="remember" value="true" checked=""/>${buttons}`
      ),
      user
    );
    expect(ticked?.page).toBe('consent');
    expect(ticked?.body.getAll('decision')).toEqual(['allow']);
    expect(ticked?.body.get('remember')).toBe('true');
    const unticked = await answerPage(
      form(
        'consent',
        `<input type="checkbox" name="remember" value="true"/>${buttons}`
      ),
      user
    );
    expect(unticked?.body.has('remember')).toBe(false);
  });

  it('types the mailed code and the new password of a sign-up, not in the "Resend code" form', async () => {
    const newUser = { ...user, mailedCode: async () => '01234567' };
    const codePage =
      form('email_code', '<button type="submit">Resend code</button>') +
      form('email_code', '<input type="text" name="otp"/>');
    const code = await answerPage(codePage, newUser);
    expect(code?.page).toBe('email_code');
    expect(code?.body.get('otp')).toBe('01234567');
    const passwordPage = form(
      'new_password',
      '<input type="password" name="new_password"/>'
    );
    const password = await answerPage(passwordPage, newUser);
    expect(password?.page).toBe('new_password');
    expect(password?.body.get('new_password')).toBe(user.password);
    const profilePage =
      form('profile', '<input type="text" name="values.name"/>') +
      `<form method="post" action="/cancel"><input type="hidden" name="csrf" value="c"/></form>`;
    const profile = await answerPage(profilePage, newUser);
    expect(profile?.page).toBe('profile');
    expect(profile?.body.get('values.name')).toBe('');
    expect(await answerPage(profilePage, user)).toBeUndefined();
    // A user who only signs in is never signed up.
    expect(await answerPage(codePage, user)).toBeUndefined();
    expect(await answerPage(passwordPage, user)).toBeUndefined();
  });

  it('answers no page that asks for something else', async () => {
    expect(
      await answerPage(form('totp', '<input name="code"/>'), user)
    ).toBeUndefined();
    expect(
      await answerPage('<h1>This sign-in has ended</h1>', user)
    ).toBeUndefined();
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

import { describe, expect, it } from 'vitest';

import { foreignRequests, type FormFacts, formProblems } from './page-code.js';

const ORIGIN = 'http://127.0.0.1:4430';
const CSRF = { name: 'csrf', pattern: '^[A-Za-z0-9_-]{43}$' };
const VALUE = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';

const form = (overrides: Partial<FormFacts> = {}): FormFacts => ({
  action: '/interaction/v1-rc.0/x/answer',
  resolvedAction: `${ORIGIN}/interaction/v1-rc.0/x/answer`,
  method: 'post',
  enctype: null,
  csrfInputs: [{ type: 'hidden', value: VALUE, disabled: false }],
  submitters: [],
  ...overrides,
});

describe('the form check', () => {
  it('passes a form that posts to the origin with one hidden CSRF input', () => {
    expect(formProblems([form(), form({ method: 'POST', enctype: FORM })], ORIGIN, CSRF)).toEqual(
      []
    );
  });

  it('fails a form without an action, or one that leaves the origin', () => {
    expect(
      formProblems([form({ action: null, resolvedAction: `${ORIGIN}/ui/x` })], ORIGIN, CSRF)
    ).toEqual(['form 1 has no action: without JavaScript it posts to the page itself']);
    expect(formProblems([form({ action: ' ' })], ORIGIN, CSRF)[0]).toContain('has no action');
    expect(
      formProblems(
        [form({ action: 'https://evil.test/a', resolvedAction: 'https://evil.test/a' })],
        ORIGIN,
        CSRF
      )
    ).toEqual([
      `form 1 (action "https://evil.test/a") posts to https://evil.test/a, off ${ORIGIN}`,
    ]);
  });

  it('fails a form without a method, with GET, or with an encoding the API does not take', () => {
    expect(formProblems([form({ method: null })], ORIGIN, CSRF)[0]).toContain('has no method');
    expect(formProblems([form({ method: 'get' })], ORIGIN, CSRF)[0]).toContain(
      'has method "get": an answer is a POST'
    );
    expect(formProblems([form({ method: 'dialog' })], ORIGIN, CSRF)).toHaveLength(1);
    expect(formProblems([form({ enctype: 'multipart/form-data' })], ORIGIN, CSRF)[0]).toContain(
      'has enctype "multipart/form-data"'
    );
  });

  it('fails a form without the CSRF input, with two, or with one it would not send', () => {
    expect(formProblems([form({ csrfInputs: [] })], ORIGIN, CSRF)[0]).toContain(
      'carries no "csrf" input'
    );
    const input = { type: 'hidden', value: VALUE, disabled: false };
    expect(formProblems([form({ csrfInputs: [input, input] })], ORIGIN, CSRF)[0]).toContain(
      'carries 2 "csrf" inputs'
    );
    expect(
      formProblems([form({ csrfInputs: [{ ...input, disabled: true }] })], ORIGIN, CSRF)
    ).toEqual([
      'form 1 (action "/interaction/v1-rc.0/x/answer"): its "csrf" input is disabled, so the form does not send it',
      'form 1 (action "/interaction/v1-rc.0/x/answer") carries no "csrf" input: the step\'s CSRF value, under the name the Interaction API gives it',
    ]);
  });

  it('fails a CSRF input that is not hidden, or whose value is not a CSRF value', () => {
    const input = { type: 'hidden', value: VALUE, disabled: false };
    expect(
      formProblems([form({ csrfInputs: [{ ...input, type: 'text' }] })], ORIGIN, CSRF)[0]
    ).toContain('is of type "text", not hidden');
    expect(
      formProblems([form({ csrfInputs: [{ ...input, value: '' }] })], ORIGIN, CSRF)[0]
    ).toContain('is not a CSRF value of the contract (^[A-Za-z0-9_-]{43}$)');
  });

  it('judges a submit button that overrides the action, the method or the encoding', () => {
    const submitter = {
      label: '<button> "Sign in"',
      formaction: 'https://evil.test/a',
      resolvedFormaction: 'https://evil.test/a',
      formmethod: 'get',
      formenctype: 'text/plain',
    };
    const problems = formProblems([form({ submitters: [submitter] })], ORIGIN, CSRF);
    expect(problems).toHaveLength(3);
    expect(problems[0]).toContain(
      'button <button> "Sign in", posts to https://evil.test/a (formaction)'
    );
    expect(
      formProblems(
        [
          form({
            submitters: [
              {
                ...submitter,
                formaction: '/a',
                resolvedFormaction: `${ORIGIN}/a`,
                formmethod: 'POST',
                formenctype: null,
              },
            ],
          }),
        ],
        ORIGIN,
        CSRF
      )
    ).toEqual([]);
  });

  it('numbers the forms of a page', () => {
    expect(formProblems([form(), form({ action: null })], ORIGIN, CSRF)[0]).toMatch(/^form 2 /);
  });
});

const FORM = 'application/x-www-form-urlencoded';

describe('the origin check', () => {
  it('fails what a page loads from another origin, once per URL, and not its own navigations', () => {
    expect(
      foreignRequests(
        [
          { url: 'https://client.test/callback?code=x', pageNavigation: true },
          { url: `${ORIGIN}/ui/assets/app.css`, pageNavigation: false },
          { url: 'https://fonts.test/a.woff2', pageNavigation: false },
          { url: 'https://fonts.test/a.woff2', pageNavigation: false },
          { url: 'data:image/png;base64,AAAA', pageNavigation: false },
          { url: 'http://127.0.0.1:4431/frame', pageNavigation: false },
        ],
        ORIGIN
      )
    ).toEqual([
      `requests https://fonts.test/a.woff2, off ${ORIGIN}`,
      `requests data:image/png;base64,AAAA, off ${ORIGIN}`,
      `requests http://127.0.0.1:4431/frame, off ${ORIGIN}`,
    ]);
  });
});

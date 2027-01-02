import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { userEvent } from 'vitest/browser';

import { ApprovalScreen } from '../screens/approval/approval-screen';
import SOURCE from './approval.js?raw';

/**
 * The approval page's script (`approval.js`), run on the page the approval
 * screen renders, with the personal read (`window.qauthPersonal`, which the
 * sign-in script keeps) given as the test's.
 */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const APPROVAL = 'urn:qauth:ia:approval:v1-rc.0';
const NOW = Date.parse('2030-01-01T10:00:00Z');

const READ: Interaction = {
  step: APPROVAL,
  alternatives: [],
  params: {
    [APPROVAL]: {
      challenge: 'c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ',
      rpId: 'localhost',
      timeout: 300000,
      userVerification: 'required',
    },
  },
  csrf: 'csrf-1',
  brand: { font: 'system', darkMode: 'enabled' },
  expiresAt: '2030-01-01T10:04:30Z',
};

const OPERATION = {
  id: 'keys.rotate',
  headline: 'Rotate the signing key <b>signing-1</b>',
  fields: [
    { label: 'Key', value: 'signing-1' },
    { label: 'Retire the old key after', value: '7 days', before: '30 days' },
    { label: 'Comment', value: '', before: 'old <img src=x onerror=alert(1)>' },
  ],
};

/**
 * The screen's page, as the server renders it, with the script run on it; with `skew`, in a
 * browser whose clock is that many milliseconds ahead of the server's.
 */
function run(personal: unknown, skew = 0, interaction = READ): void {
  document.documentElement.lang = 'en';
  document.body.innerHTML = renderToString(
    createElement(I18nProvider, {
      locale: 'en',
      children: createElement(ApprovalScreen, {
        interactionId: ID,
        interaction,
      }),
    })
  );
  if (skew !== 0) vi.setSystemTime(Date.now() + skew);
  (window as { qauthPersonal?: unknown }).qauthPersonal =
    Promise.resolve(personal);
  new Function(SOURCE)();
}

const settle = () => vi.advanceTimersByTimeAsync(0);
const one = (name: string) =>
  document.querySelector(`[data-approval-${name}]`) as HTMLElement;
const approve = () =>
  document.querySelector(
    'form[data-passkey] [data-passkey-start]'
  ) as HTMLButtonElement;
/** The elements of `selector` that show: neither they nor a box around them is hidden. */
const shown = (selector: string) =>
  [...document.querySelectorAll<HTMLElement>(selector)].filter(
    (el) => el.closest('[hidden]') === null
  );

afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = '';
  delete (window as { qauthPersonal?: unknown }).qauthPersonal;
});

describe('the approval script (#622)', () => {
  it('draws the operation as text, a change beside the value it replaces, then enables Approve', async () => {
    vi.useFakeTimers({ now: NOW });
    run({
      operation: OPERATION,
      ownRequest: false,
      approvalsRequired: 2,
      approvalsGiven: 1,
    });
    expect(approve().disabled).toBe(true);
    await settle();

    expect(one('operation').hidden).toBe(false);
    expect(one('pending').hidden).toBe(true);
    // Markup in a stored string is text, never an element.
    expect(one('headline').textContent).toBe(
      'Rotate the signing key <b>signing-1</b>'
    );
    expect(one('headline').querySelector('b')).toBeNull();
    expect(one('id').textContent).toBe('keys.rotate');
    const rows = [...one('fields').children].map((row) =>
      [...row.querySelectorAll('dt, dd')].map((cell) => cell.textContent)
    );
    expect(rows).toEqual([
      ['Key', 'signing-1'],
      ['Retire the old key after', '7 days', 'Before: 30 days'],
      ['Comment', '(empty)', 'Before: old <img src=x onerror=alert(1)>'],
    ]);
    expect(document.querySelector('img')).toBeNull();
    expect(shown('[data-approval-own]').map((el) => el.textContent)).toEqual([
      'Another admin, or a service account, asked for this change.',
    ]);
    expect(
      shown('[data-approval-count]').map((el) => el.dataset['approvalCount'])
    ).toEqual(['2-1']);
    expect(one('note').hidden).toBe(true);
    expect(approve().disabled).toBe(false);
  });

  it('quotes the requester’s note apart from the operation, captioned as theirs', async () => {
    vi.useFakeTimers({ now: NOW });
    run({
      operation: OPERATION,
      note: {
        type: 'quote',
        source: 'requester',
        text: 'Approve <script>x</script> now',
      },
      ownRequest: true,
      approvalsRequired: 1,
      approvalsGiven: 0,
    });
    await settle();

    expect(one('note').hidden).toBe(false);
    // Apart from the operation: outside its box, so it is never read as one of its lines.
    expect(one('note').closest('[data-approval-operation]')).toBeNull();
    const quote = one('note-text');
    expect(quote.localName).toBe('blockquote');
    expect(quote.textContent).toBe('Approve <script>x</script> now');
    expect(quote.querySelector('script')).toBeNull();
    expect(shown('[data-approval-own]').map((el) => el.textContent)).toEqual([
      'You asked for this change. Approving it confirms that the request is yours.',
      'Your note. It is not part of the change.',
    ]);
    expect(
      shown('[data-approval-count]').map((el) => el.dataset['approvalCount'])
    ).toEqual(['1-0']);
  });

  it('draws a change of the person’s own account the same way, with no one else named (#1665)', async () => {
    vi.useFakeTimers({ now: NOW });
    const own: Interaction = {
      ...READ,
      params: {
        [APPROVAL]: {
          challenge: 'c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ',
          rpId: 'localhost',
          timeout: 300000,
          userVerification: 'required',
          operationOf: 'account',
        },
      },
    };
    run(
      {
        operation: {
          id: 'account.agents.rootCeiling.raise',
          headline: 'Let your agent release-bot do more',
          fields: [
            { label: 'Scope added', value: 'repo:write' },
            { label: 'Longest run', value: '8 hours', before: '1 hour' },
          ],
        },
        ownRequest: true,
        approvalsRequired: 1,
        approvalsGiven: 0,
      },
      0,
      own
    );
    expect(approve().disabled).toBe(true);
    await settle();

    expect(one('operation').hidden).toBe(false);
    expect(one('pending').hidden).toBe(true);
    expect(one('failed').hidden).toBe(true);
    expect(one('headline').textContent).toBe(
      'Let your agent release-bot do more'
    );
    expect(one('fields').textContent).toContain('Before: 1 hour');
    expect(one('note').hidden).toBe(true);
    expect(shown('[data-approval-own]').map((el) => el.textContent)).toEqual([
      'You asked for this change. Approving it confirms that the request is yours.',
    ]);
    expect(shown('[data-approval-count]')).toEqual([]);
    expect(approve().disabled).toBe(false);

    await vi.advanceTimersByTimeAsync(270_000);
    expect(one('expired').hidden).toBe(false);
    expect(one('expired').textContent).toContain('start again');
    expect(approve().disabled).toBe(true);
    expect(document.body.textContent).not.toMatch(/admin/i);
  });

  it('shows its error state and keeps Approve disabled when the read brought no operation', async () => {
    vi.useFakeTimers({ now: NOW });
    run(undefined);
    await settle();

    expect(one('failed').hidden).toBe(false);
    expect(one('operation').hidden).toBe(true);
    expect(one('pending').hidden).toBe(true);
    expect(approve().disabled).toBe(true);
  });

  it('keeps a press before the operation is shown from approving', async () => {
    vi.useFakeTimers({ now: NOW });
    let resolve: (value: unknown) => void = () => undefined;
    run(new Promise((r) => (resolve = r)));
    const pressed = vi.fn();
    // As the passkey script shows it, and as nothing but this script would hold it back.
    (document.querySelector('[data-passkey-control]') as HTMLElement).hidden =
      false;
    approve().disabled = false;
    approve().addEventListener('click', pressed);
    await userEvent.click(approve());
    expect(pressed).not.toHaveBeenCalled();
    resolve({
      operation: OPERATION,
      ownRequest: false,
      approvalsRequired: 1,
      approvalsGiven: 0,
    });
    await settle();
    await userEvent.click(approve());
    expect(pressed).toHaveBeenCalledOnce();
  });

  it('counts the expiry down, and once it passes says so and disables Approve', async () => {
    vi.useFakeTimers({ now: NOW });
    run({
      operation: OPERATION,
      ownRequest: false,
      approvalsRequired: 1,
      approvalsGiven: 0,
    });
    await settle();
    expect(one('expires').textContent).toBe('in 5 minutes');

    await vi.advanceTimersByTimeAsync(31_000);
    expect(one('expires').textContent).toBe('in 4 minutes');
    await vi.advanceTimersByTimeAsync(180_000);
    expect(one('expires').textContent).toBe('in 1 minute');
    expect(approve().disabled).toBe(false);

    await vi.advanceTimersByTimeAsync(60_000);
    expect(one('expires-line').hidden).toBe(true);
    expect(one('expired').hidden).toBe(false);
    expect(approve().disabled).toBe(true);
  });

  it('counts from the time the server left, so a browser clock set ahead does not end it', async () => {
    vi.useFakeTimers({ now: NOW });
    run(
      {
        operation: OPERATION,
        ownRequest: false,
        approvalsRequired: 1,
        approvalsGiven: 0,
      },
      600_000
    );
    await settle();
    expect(one('expired').hidden).toBe(true);
    expect(one('expires').textContent).toBe('in 5 minutes');
    expect(approve().disabled).toBe(false);
    await vi.advanceTimersByTimeAsync(270_000);
    expect(one('expired').hidden).toBe(false);
    expect(approve().disabled).toBe(true);
  });

  it('never enables Approve for a request that expired before its read came', async () => {
    vi.useFakeTimers({ now: Date.parse(READ.expiresAt) + 1 });
    run({
      operation: OPERATION,
      ownRequest: false,
      approvalsRequired: 1,
      approvalsGiven: 0,
    });
    await settle();
    expect(one('expired').hidden).toBe(false);
    expect(approve().disabled).toBe(true);
  });
});

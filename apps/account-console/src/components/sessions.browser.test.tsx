import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { SessionsPage } from './sessions';
import type { ConsoleSessions } from './sessions-data';

const en = translatorFor('en');

const THIS = '3f2a9c1e-7b4d-4e8f-9a6b-1c2d3e4f5a6b';
const PHONE = '7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e';

const SESSIONS: ConsoleSessions = {
  items: [
    {
      id: THIS,
      current: true,
      createdAt: '2026-12-21T08:14:05Z',
      lastSeenAt: '2026-12-21T08:31:40Z',
      device: 'Firefox on Linux',
      location: { country: 'DE', region: 'Berlin' },
    },
    {
      id: PHONE,
      current: false,
      createdAt: '2026-12-18T22:05:10Z',
      lastSeenAt: '2026-12-20T23:41:00Z',
      device: 'Safari on iPhone',
    },
  ],
  more: false,
};

/** The action route answering each post with the next of `results`, and what it was sent. */
function answering(...results: ActionResult[]) {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      const result = results[Math.min(bodies.length, results.length) - 1];
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    })
  );
  return bodies;
}

beforeEach(() => window.history.replaceState(null, '', '/sessions'));

async function renderPage(sessions: ConsoleSessions = SESSIONS) {
  await render(
    <I18nProvider locale="en">
      <SessionsPage sessions={sessions} csrf="check" />
    </I18nProvider>
  );
}

const entry = (id: string) =>
  document.querySelector<HTMLElement>(`[data-session="${id}"]`);
const outcome = () =>
  document.querySelector<HTMLElement>('[data-session-outcome]');
const end = page.getByRole('button', { name: en.t('account.sessions.end') });

describe('the sessions list', () => {
  it('marks this browser’s session, says an unknown location, and ends no session of its own', async () => {
    await renderPage();
    const mine = entry(THIS);
    expect(mine?.hasAttribute('data-current-session')).toBe(true);
    expect(mine?.textContent).toContain(en.t('account.sessions.this-session'));
    expect(mine?.textContent).toContain('Berlin, Germany');
    expect(mine?.querySelector('button')).toBeNull();
    const phone = entry(PHONE);
    expect(phone?.textContent).toContain(
      en.t('account.sessions.location.unknown')
    );
    // The heading names the entry, and describes its button.
    const heading = phone?.querySelector('h3')?.textContent ?? '';
    await expect.element(phone).toHaveAccessibleName(heading);
    await expect.element(end).toHaveAccessibleDescription(heading);
  });

  it('says that an agent may go on after a sign-out, and where to remove its access (#1726)', async () => {
    await renderPage();
    await expect
      .element(page.getByText(en.t('account.sessions.agents')))
      .toBeVisible();
    await expect
      .element(
        page.getByRole('link', { name: en.t('account.sessions.agents.link') })
      )
      .toHaveAttribute('href', '/connected-apps');
    // Where the person confirms signing out everywhere, in the words of the page it names.
    expect(en.t('account.sessions.everywhere.dialog.body')).toContain(
      en.t('account.nav.connected-apps')
    );
  });

  it('ends one session, takes it off the list, says so and moves the focus there', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'sessions.end',
      data: { ended: PHONE },
    });
    await renderPage();
    await userEvent.click(end);
    await expect
      .element(page.getByRole('status'))
      .toHaveTextContent(
        en.t('account.sessions.ended', { device: 'Safari on iPhone' })
      );
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/sessions',
        action: 'run',
        name: 'sessions.end',
        input: { sessionId: PHONE },
      },
    ]);
    expect(entry(PHONE)).toBeNull();
    await expect.poll(() => document.activeElement).toBe(outcome());
  });

  it('says a session ended already, and takes it off the list', async () => {
    answering({
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'sessions.end',
    });
    await renderPage();
    await userEvent.click(end);
    await expect
      .poll(() => outcome()?.textContent)
      .toBe(
        en.t('account.sessions.already-ended', { device: 'Safari on iPhone' })
      );
    expect(entry(PHONE)).toBeNull();
  });

  it('keeps a session it could not end, and never calls an undecided end not made', async () => {
    answering({
      kind: 'refused',
      status: 502,
      code: 'account_api_unavailable',
    });
    await renderPage();
    await userEvent.click(end);
    await expect
      .poll(() => outcome()?.textContent)
      .toBe(
        en.t('account.action.undecided', {
          errorCode: 'account_api_unavailable',
        })
      );
    expect(entry(PHONE)).not.toBeNull();
  });
});

describe('sign out everywhere', () => {
  const opener = page.getByRole('button', {
    name: en.t('account.sessions.everywhere.open'),
  });
  const dialog = page.getByRole('alertdialog');
  const inDialog = (name: string) => dialog.getByRole('button', { name });
  const cancel = inDialog(en.t('account.sessions.everywhere.dialog.cancel'));
  const confirm = inDialog(en.t('account.sessions.everywhere.dialog.confirm'));
  const confirmOthers = inDialog(
    en.t('account.sessions.everywhere.dialog.confirm-others')
  );
  const keepThisBrowser = dialog.getByRole('checkbox');

  it('asks first, in a dialog that takes the focus and gives it back when cancelled', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'sessions.endAll',
      data: null,
    });
    await renderPage();
    await userEvent.click(opener);
    await expect
      .element(dialog)
      .toHaveAccessibleName(en.t('account.sessions.everywhere.dialog.title'));
    await expect
      .poll(() => dialog.element().contains(document.activeElement))
      .toBe(true);
    expect(bodies).toEqual([]);

    await userEvent.click(cancel);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('opens afresh each time: this browser not kept, and no earlier answer', async () => {
    answering({
      kind: 'refused',
      status: 502,
      code: 'account_api_unavailable',
    });
    await renderPage();
    await userEvent.click(opener);
    await userEvent.click(keepThisBrowser);
    await userEvent.click(confirmOthers);
    await expect.element(dialog).toMatchTextContent(
      en.t('account.action.undecided', {
        errorCode: 'account_api_unavailable',
      })
    );
    await userEvent.click(cancel);
    await userEvent.click(opener);
    await expect.element(keepThisBrowser).not.toBeChecked();
    await expect
      .element(dialog)
      .not.toMatchTextContent('account_api_unavailable');
  });

  it('closes on Escape, ending nothing, and gives the focus back', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'sessions.endAll',
      data: null,
    });
    await renderPage();
    await userEvent.click(opener);
    await expect.element(dialog).toBeVisible();
    await userEvent.keyboard('{Escape}');
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('signs out everywhere, this browser too, then signs out of the console', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'sessions.endAll',
      data: null,
    });
    const held = holdNavigations();
    await renderPage();
    await userEvent.click(opener);
    await userEvent.click(confirm);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.sessions.everywhere.signing-out'));
    expect(bodies.map((body) => body['name'])).toEqual(['sessions.endAll']);
    await expect.poll(() => held).toHaveLength(1);
    expect(held[0]?.url).toBe('/auth/logout');
    expect(held[0]?.formData?.get('csrf')).toBe('check');
  });

  it('keeps this browser when asked: the everywhere-else action, and the renewal it answers', async () => {
    const bodies = answering({
      kind: 'renewSignIn',
      url: '/auth/login?returnTo=%2Fsessions%3Frenewed%3Dabc',
    });
    const held = holdNavigations();
    await renderPage();
    await userEvent.click(opener);
    await expect.element(keepThisBrowser).not.toBeChecked();
    await userEvent.click(keepThisBrowser);
    await expect.element(keepThisBrowser).toBeChecked();
    // The button says what it does now.
    await userEvent.click(confirmOthers);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.sessions.everywhere.renewing'));
    expect(bodies.map((body) => body['name'])).toEqual(['sessions.endOthers']);
    expect(held).toEqual([
      {
        type: 'push',
        url: '/auth/login?returnTo=%2Fsessions%3Frenewed%3Dabc',
        formData: null,
      },
    ]);
  });

  it('says a refusal in the dialog, which stays open', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'sign_in_not_renewed',
      name: 'x',
    });
    await renderPage();
    await userEvent.click(opener);
    await userEvent.click(confirm);
    await expect
      .element(dialog)
      .toMatchTextContent(
        en.t('account.action.refused', { errorCode: 'sign_in_not_renewed' })
      );
  });
});

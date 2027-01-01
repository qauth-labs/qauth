import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { type ReportOutcome, SecurityLogPage } from './security-log';
import type { SecurityLogView } from './security-log-data';

const en = translatorFor('en');

const SIGN_IN = '0f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a';
const PHONE = '6a5b4c3d-2e1f-4a0b-9c8d-7e6f5a4b3c2d';
const DISABLED = '9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b';

const VIEW: SecurityLogView = {
  log: {
    items: [
      {
        id: SIGN_IN,
        kind: 'signed_in',
        occurredAt: '2026-12-21T08:14:05Z',
        initiator: 'user',
        delegated: false,
        reportable: false,
        device: 'Firefox on Linux',
        location: { country: 'DE', region: 'Berlin', city: 'Berlin' },
      },
      {
        id: PHONE,
        kind: 'new_device',
        occurredAt: '2026-12-18T22:05:10Z',
        initiator: 'user',
        delegated: false,
        reportable: true,
        device: 'Safari on iPhone',
        location: { country: 'JP', region: 'Tokyo', city: 'Shibuya' },
      },
      {
        id: DISABLED,
        kind: 'credential_disabled',
        occurredAt: '2026-12-05T03:12:00Z',
        initiator: 'system',
        delegated: true,
        reportable: false,
        credentialType: 'recovery_codes',
        client: { id: 'cli-tool' },
      },
    ],
    nextCursor: 'MjA',
  },
  older: false,
};

beforeEach(() => window.history.replaceState(null, '', '/'));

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

const logPage = (view: SecurityLogView, preview?: ReportOutcome) => (
  <I18nProvider locale="en">
    <SecurityLogPage
      view={view}
      csrf="check"
      {...(preview === undefined ? {} : { preview })}
    />
  </I18nProvider>
);

const renderPage = (view: SecurityLogView = VIEW, preview?: ReportOutcome) =>
  render(logPage(view, preview));

const dialog = page.getByRole('alertdialog');
const cancel = dialog.getByRole('button', {
  name: en.t('account.security-log.report.cancel'),
});
const confirm = dialog.getByRole('button', {
  name: en.t('account.security-log.report.confirm'),
});
const entryOf = (id: string) =>
  document.querySelector(`[data-security-log-entry="${id}"]`);
const reportButton = page.getByRole('button', {
  name: en.t('account.security-log.report.open'),
});
const outcome = () => document.querySelector('[data-security-log-outcome]');

describe('the security log', () => {
  it('shows each entry’s facts, who did it when not the person, and a report on a sign-in not yet reported', async () => {
    await renderPage();
    const own = entryOf(SIGN_IN);
    expect(own?.querySelector('h3')?.textContent).toBe(
      en.t('account.security-log.kind.signed-in')
    );
    expect(own?.textContent).toContain('Firefox on Linux');
    expect(own?.textContent).toContain('Berlin, Germany');
    expect(own?.querySelector('button')).toBeNull();

    const phone = entryOf(PHONE);
    expect(phone?.textContent).toContain('Shibuya, Tokyo, Japan');
    const heading = phone?.querySelector('h3');
    const time = phone?.querySelector('time');
    expect(phone?.getAttribute('aria-labelledby')).toBe(heading?.id);
    expect(
      phone?.querySelector('button')?.getAttribute('aria-describedby')
    ).toBe(`${heading?.id} ${time?.id}`);

    const disabled = entryOf(DISABLED);
    expect(disabled?.textContent).toContain(
      en.t('account.security-log.credential.recovery-codes')
    );
    expect(disabled?.textContent).toContain('cli-tool');
    expect(disabled?.textContent).toContain(
      en.t('account.security-log.by.system')
    );
    expect(disabled?.textContent).toContain(
      en.t('account.security-log.delegated')
    );
    expect(disabled?.querySelector('button')).toBeNull();
    // Neither a device nor a place the event did not record.
    expect(disabled?.textContent).not.toContain(
      en.t('account.security-log.device')
    );
    expect(disabled?.textContent).not.toContain(
      en.t('account.security-log.location')
    );

    const older = [...document.querySelectorAll('a')].find(
      (link) => link.textContent === en.t('account.security-log.older')
    );
    expect(older?.getAttribute('href')).toBe('/security-log?cursor=MjA');
  });

  it('says of a consent that it was an AI agent’s, and lists it under its kind (#1688)', async () => {
    const consent = {
      kind: 'consent_granted',
      occurredAt: '2027-01-01T02:05:09Z',
      initiator: 'user',
      delegated: false,
      reportable: false,
      client: { id: 'agent-app', name: 'agent.example.com' },
    } as const;
    await renderPage({
      log: {
        items: [
          { ...consent, id: SIGN_IN, newAgentGrant: true },
          { ...consent, id: PHONE },
        ],
        nextCursor: null,
      },
      older: false,
    });
    const headings = [
      ...document.querySelectorAll('[data-kind="consent_granted"] h3'),
    ].map((heading) => heading.textContent);
    expect(headings).toEqual([
      en.t('account.security-log.new-agent-grant'),
      en.t('account.security-log.kind.consent-granted'),
    ]);
  });

  it('keeps the kind chosen in the filter and in the link to older entries', async () => {
    await renderPage({ ...VIEW, kind: 'new_device' });
    const select = document.querySelector<HTMLSelectElement>(
      'select[name="kind"]'
    );
    expect(select?.value).toBe('new_device');
    expect(select?.closest('form')?.getAttribute('method')).toBe('get');
    const hrefs = [...document.querySelectorAll('a')].map((link) =>
      link.getAttribute('href')
    );
    expect(hrefs).toContain('/security-log?kind=new_device&cursor=MjA');
    expect(hrefs).toContain('/security-log');
  });

  it('says when the log is empty, and when it has nothing of the kind chosen', async () => {
    const screen = await renderPage({
      log: { items: [], nextCursor: null },
      older: false,
    });
    const { container } = screen;
    expect(container.textContent).toContain(en.t('account.security-log.none'));
    await screen.rerender(
      logPage({
        log: { items: [], nextCursor: null },
        kind: 'signed_in',
        older: false,
      })
    );
    expect(container.textContent).toContain(
      en.t('account.security-log.none-of-kind', {
        kind: en.t('account.security-log.kind.signed-in'),
      })
    );
  });
});

describe('this wasn’t me', () => {
  it('asks first, in a dialog that takes the focus and gives it back when cancelled', async () => {
    const bodies = answering({ kind: 'renewSignIn', url: '/auth/login' });
    await renderPage();
    await userEvent.click(reportButton);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.security-log.report.title'));
    await expect.element(dialog).toMatchTextContent('Safari on iPhone');
    await expect
      .poll(() => dialog.element().contains(document.activeElement))
      .toBe(true);
    await userEvent.click(cancel);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(reportButton).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('closes on Escape, reporting nothing', async () => {
    const bodies = answering({ kind: 'renewSignIn', url: '/auth/login' });
    await renderPage();
    await userEvent.click(reportButton);
    await expect
      .poll(() => dialog.element().contains(document.activeElement))
      .toBe(true);
    await userEvent.keyboard('{Escape}');
    await expect.element(dialog).not.toBeInTheDocument();
    expect(bodies).toEqual([]);
  });

  it('reports the entry, says so, marks it reported, and moves the focus there', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'securityLog.report',
      data: { reported: PHONE },
    });
    await renderPage();
    await userEvent.click(reportButton);
    await userEvent.click(confirm);
    await expect.element(dialog).not.toBeInTheDocument();
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/',
        action: 'run',
        name: 'securityLog.report',
        input: { entryId: PHONE },
      },
    ]);
    await expect
      .poll(() => outcome()?.textContent)
      .toContain(en.t('account.security-log.reported'));
    await expect.poll(() => document.activeElement).toBe(outcome());
    expect(entryOf(PHONE)?.textContent).toContain(
      en.t('account.security-log.reported-mark')
    );
    expect(entryOf(PHONE)?.querySelector('button')).toBeNull();
  });

  it('waits for a sign-in the account API asks for, with nothing more pressed', async () => {
    answering({ kind: 'signInAgain', url: '/auth/login?maxAge=0' });
    const held = holdNavigations();
    await renderPage();
    await userEvent.click(reportButton);
    await userEvent.click(confirm);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.action.sign-in-again'));
    await expect.element(cancel).toBeDisabled();
    await expect
      .poll(() => held)
      .toEqual([{ type: 'push', url: '/auth/login?maxAge=0', formData: null }]);
  });

  it('says a sign-in was reported already, marks it, and moves the focus there', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'conflict',
      name: 'securityLog.report',
    });
    await renderPage();
    await userEvent.click(reportButton);
    await userEvent.click(confirm);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect
      .poll(() => outcome()?.textContent)
      .toContain(en.t('account.security-log.report.conflict'));
    await expect.poll(() => document.activeElement).toBe(outcome());
    expect(entryOf(PHONE)?.textContent).toContain(
      en.t('account.security-log.reported-mark')
    );
    expect(entryOf(PHONE)?.querySelector('button')).toBeNull();
  });

  it('takes an entry gone from the log off the list, and says so', async () => {
    answering({
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'securityLog.report',
    });
    await renderPage();
    await userEvent.click(reportButton);
    await userEvent.click(confirm);
    await expect.poll(() => entryOf(PHONE)).toBeNull();
    expect(outcome()?.textContent).toBe(
      en.t('account.security-log.report.not-found')
    );
  });

  it('says any other refusal in the dialog, which stays open, and never calls an undecided report not made', async () => {
    answering({
      kind: 'refused',
      status: 502,
      code: 'account_api_unavailable',
    });
    await renderPage();
    await userEvent.click(reportButton);
    await userEvent.click(confirm);
    await expect.element(dialog).toMatchTextContent(
      en.t('account.action.undecided', {
        errorCode: 'account_api_unavailable',
      })
    );
    expect(entryOf(PHONE)?.querySelector('button')).not.toBeNull();
  });

  it('shows a report’s outcome the checks preview, with nothing sent', async () => {
    const bodies = answering({ kind: 'closed' });
    await renderPage(VIEW, {
      entryId: PHONE,
      result: {
        kind: 'done',
        name: 'securityLog.report',
        data: { reported: PHONE },
      },
    });
    expect(outcome()?.textContent).toContain(
      en.t('account.security-log.reported')
    );
    expect(outcome()?.querySelector('a')?.getAttribute('href')).toBe(
      '/sessions'
    );
    expect(entryOf(PHONE)?.textContent).toContain(
      en.t('account.security-log.reported-mark')
    );
    expect(bodies).toEqual([]);
  });
});

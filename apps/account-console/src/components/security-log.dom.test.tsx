// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { type ReportOutcome, SecurityLogPage } from './security-log';
import type { SecurityLogView } from './security-log-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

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

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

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

async function renderPage(view: SecurityLogView = VIEW, preview?: ReportOutcome) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <SecurityLogPage view={view} csrf="check" {...(preview === undefined ? {} : { preview })} />
      </I18nProvider>
    );
  });
}

/** The button whose text is `text`, in `scope`. */
function button(text: string, scope: ParentNode = document): HTMLButtonElement {
  const found = [...scope.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === text
  );
  if (found === undefined) throw new Error(`no button "${text}"`);
  return found;
}

/** Let the page's effects and the dialog's frames run; focus moves are awaited where they are checked. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

async function press(element: HTMLElement) {
  await act(async () => {
    element.focus();
    element.click();
  });
  await settle();
}

const dialogOf = () => document.querySelector<HTMLElement>('[role="alertdialog"]');
const entryOf = (id: string) => container.querySelector(`[data-security-log-entry="${id}"]`);
const reportButton = () => button(en.t('account.security-log.report.open'));

describe('the security log', () => {
  it('shows each entry’s facts, who did it when not the person, and a report on a sign-in not yet reported', async () => {
    await renderPage();
    const own = entryOf(SIGN_IN);
    expect(own?.querySelector('h3')?.textContent).toBe(en.t('account.security-log.kind.signed-in'));
    expect(own?.textContent).toContain('Firefox on Linux');
    expect(own?.textContent).toContain('Berlin, Germany');
    expect(own?.querySelector('button')).toBeNull();

    const phone = entryOf(PHONE);
    expect(phone?.textContent).toContain('Shibuya, Tokyo, Japan');
    const heading = phone?.querySelector('h3');
    const time = phone?.querySelector('time');
    expect(phone?.getAttribute('aria-labelledby')).toBe(heading?.id);
    expect(phone?.querySelector('button')?.getAttribute('aria-describedby')).toBe(
      `${heading?.id} ${time?.id}`
    );

    const disabled = entryOf(DISABLED);
    expect(disabled?.textContent).toContain(en.t('account.security-log.credential.recovery-codes'));
    expect(disabled?.textContent).toContain('cli-tool');
    expect(disabled?.textContent).toContain(en.t('account.security-log.by.system'));
    expect(disabled?.textContent).toContain(en.t('account.security-log.delegated'));
    expect(disabled?.querySelector('button')).toBeNull();
    // Neither a device nor a place the event did not record.
    expect(disabled?.textContent).not.toContain(en.t('account.security-log.device'));
    expect(disabled?.textContent).not.toContain(en.t('account.security-log.location'));

    const older = [...container.querySelectorAll('a')].find(
      (link) => link.textContent === en.t('account.security-log.older')
    );
    expect(older?.getAttribute('href')).toBe('/security-log?cursor=MjA');
  });

  it('keeps the kind chosen in the filter and in the link to older entries', async () => {
    await renderPage({ ...VIEW, kind: 'new_device' });
    const select = container.querySelector<HTMLSelectElement>('select[name="kind"]');
    expect(select?.value).toBe('new_device');
    expect(select?.closest('form')?.getAttribute('method')).toBe('get');
    const hrefs = [...container.querySelectorAll('a')].map((link) => link.getAttribute('href'));
    expect(hrefs).toContain('/security-log?kind=new_device&cursor=MjA');
    expect(hrefs).toContain('/security-log');
  });

  it('says when the log is empty, and when it has nothing of the kind chosen', async () => {
    await renderPage({ log: { items: [], nextCursor: null }, older: false });
    expect(container.textContent).toContain(en.t('account.security-log.none'));
    await renderPage({ log: { items: [], nextCursor: null }, kind: 'signed_in', older: false });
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
    const opener = reportButton();
    await press(opener);
    const dialog = dialogOf();
    expect(dialog?.textContent).toContain(en.t('account.security-log.report.title'));
    expect(dialog?.textContent).toContain('Safari on iPhone');
    await vi.waitFor(() => expect(dialog?.contains(document.activeElement)).toBe(true));
    await press(button(en.t('account.security-log.report.cancel'), dialog ?? document));
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
    expect(bodies).toEqual([]);
  });

  it('closes on Escape, reporting nothing', async () => {
    const bodies = answering({ kind: 'renewSignIn', url: '/auth/login' });
    await renderPage();
    await press(reportButton());
    await act(async () => {
      document.activeElement?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })
      );
    });
    await settle();
    expect(dialogOf()).toBeNull();
    expect(bodies).toEqual([]);
  });

  it('reports the entry, says so, marks it reported, and moves the focus there', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'securityLog.report',
      data: { reported: PHONE },
    });
    await renderPage();
    await press(reportButton());
    await press(button(en.t('account.security-log.report.confirm'), dialogOf() ?? document));
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/',
        action: 'run',
        name: 'securityLog.report',
        input: { entryId: PHONE },
      },
    ]);
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() =>
      expect(document.activeElement).toBe(container.querySelector('[data-security-log-outcome]'))
    );
    expect(container.querySelector('[data-security-log-outcome]')?.textContent).toContain(
      en.t('account.security-log.reported')
    );
    expect(entryOf(PHONE)?.textContent).toContain(en.t('account.security-log.reported-mark'));
    expect(entryOf(PHONE)?.querySelector('button')).toBeNull();
  });

  it('waits for a sign-in the account API asks for, with nothing more pressed', async () => {
    answering({ kind: 'signInAgain', url: '/auth/login?maxAge=0' });
    await renderPage();
    await press(reportButton());
    await press(button(en.t('account.security-log.report.confirm'), dialogOf() ?? document));
    expect(dialogOf()?.textContent).toContain(en.t('account.action.sign-in-again'));
    expect(
      button(en.t('account.security-log.report.cancel'), dialogOf() ?? document).disabled
    ).toBe(true);
  });

  it('says a sign-in was reported already, marks it, and moves the focus there', async () => {
    answering({ kind: 'refused', status: 409, code: 'conflict', name: 'securityLog.report' });
    await renderPage();
    await press(reportButton());
    await press(button(en.t('account.security-log.report.confirm'), dialogOf() ?? document));
    expect(dialogOf()).toBeNull();
    const outcome = container.querySelector<HTMLElement>('[data-security-log-outcome]');
    await vi.waitFor(() =>
      expect(outcome?.textContent ?? container.textContent).toContain(
        en.t('account.security-log.report.conflict')
      )
    );
    await vi.waitFor(() =>
      expect(document.activeElement).toBe(container.querySelector('[data-security-log-outcome]'))
    );
    expect(entryOf(PHONE)?.textContent).toContain(en.t('account.security-log.reported-mark'));
    expect(entryOf(PHONE)?.querySelector('button')).toBeNull();
  });

  it('takes an entry gone from the log off the list, and says so', async () => {
    answering({ kind: 'refused', status: 404, code: 'not_found', name: 'securityLog.report' });
    await renderPage();
    await press(reportButton());
    await press(button(en.t('account.security-log.report.confirm'), dialogOf() ?? document));
    await vi.waitFor(() => expect(entryOf(PHONE)).toBeNull());
    expect(container.querySelector('[data-security-log-outcome]')?.textContent).toBe(
      en.t('account.security-log.report.not-found')
    );
  });

  it('says any other refusal in the dialog, which stays open, and never calls an undecided report not made', async () => {
    answering({ kind: 'refused', status: 502, code: 'account_api_unavailable' });
    await renderPage();
    await press(reportButton());
    await press(button(en.t('account.security-log.report.confirm'), dialogOf() ?? document));
    expect(dialogOf()?.textContent).toContain(
      en.t('account.action.undecided', { errorCode: 'account_api_unavailable' })
    );
    expect(entryOf(PHONE)?.querySelector('button')).not.toBeNull();
  });

  it('shows a report’s outcome the checks preview, with nothing sent', async () => {
    const bodies = answering({ kind: 'closed' });
    await renderPage(VIEW, {
      entryId: PHONE,
      result: { kind: 'done', name: 'securityLog.report', data: { reported: PHONE } },
    });
    const outcome = container.querySelector('[data-security-log-outcome]');
    expect(outcome?.textContent).toContain(en.t('account.security-log.reported'));
    expect(outcome?.querySelector('a')?.getAttribute('href')).toBe('/sessions');
    expect(entryOf(PHONE)?.textContent).toContain(en.t('account.security-log.reported-mark'));
    expect(bodies).toEqual([]);
  });
});

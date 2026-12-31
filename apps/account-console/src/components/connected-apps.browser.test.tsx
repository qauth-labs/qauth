import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import {
  appName,
  ConnectedAppsPage,
  type RemovalOutcome,
} from './connected-apps';
import type { ConnectedApp, ConnectedAppsView } from './connected-apps-data';

const en = translatorFor('en');

const NOTES: ConnectedApp = {
  id: '4c0e1d2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f',
  clientId: 'https://notes.example.com/client.json',
  verified: {
    how: 'published',
    host: 'notes.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  declaredName: 'Example Notes',
  newClient: false,
  scopes: ['openid', 'offline_access', 'notes:read'],
  grantedAt: '2026-12-12T15:03:27Z',
};

const PRINTER: ConnectedApp = {
  id: '6e203f41-5c6d-4e7f-8a81-9c0d1e2f3a4b',
  clientId: 'dcr-1a2b3c4d5e6f',
  // A right-to-left override, which would write the rest of the line backwards.
  declaredName: 'Photo \u202EPrinter',
  newClient: true,
  scopes: [],
  grantedAt: '2026-11-20T19:41:10Z',
};

const NAMELESS: ConnectedApp = {
  id: '5d1f2e30-4b5c-4d6e-9f70-8b9c0d1e2f3a',
  clientId: 'dcr-7f3a9c1e2b4d',
  newClient: false,
  scopes: ['openid'],
  grantedAt: '2026-10-02T06:20:00Z',
};

const SHARED: ConnectedApp = {
  id: '7f314052-6d7e-4f80-9b92-ad1e2f3a4b5c',
  clientId: 'https://quick.pages.example/client.json',
  verified: {
    how: 'operator',
    host: 'quick.pages.example',
    registrableDomain: 'quick.pages.example',
    sharedHosting: true,
  },
  newClient: false,
  scopes: ['email'],
  grantedAt: '2026-10-01T06:20:00Z',
};

/** An app an admin registered, with a verified domain that is not shared hosting. */
const DASHBOARD: ConnectedApp = {
  id: '9b536274-8f90-4ba2-9db4-cf304b5c6d7e',
  clientId: 'team-dashboard',
  verified: {
    how: 'operator',
    host: 'dashboard.example.org',
    registrableDomain: 'example.org',
    sharedHosting: false,
  },
  declaredName: 'Team Dashboard',
  newClient: false,
  scopes: ['openid'],
  grantedAt: '2026-11-04T09:30:00Z',
};

/** Another app whose details are published on the host of {@link NOTES}, under the same name. */
const NOTES_COPY: ConnectedApp = {
  ...NOTES,
  id: 'ac647385-90a1-4cb3-8ec5-d0415c6d7e8f',
  clientId: 'https://notes.example.com/~someone/client.json',
};

const VIEW: ConnectedAppsView = {
  apps: { items: [NOTES, PRINTER, NAMELESS, SHARED], nextCursor: null },
  later: false,
};

beforeEach(() => window.history.replaceState(null, '', '/'));

/** The action route answering each post with `result`, and what it was sent. */
function answering(result: ActionResult) {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    })
  );
  return bodies;
}

const renderPage = async (
  view: ConnectedAppsView = VIEW,
  preview?: RemovalOutcome
) =>
  await render(
    <I18nProvider locale="en">
      <ConnectedAppsPage
        view={view}
        csrf="check"
        {...(preview === undefined ? {} : { preview })}
      />
    </I18nProvider>
  );

const dialog = page.getByRole('alertdialog');
const cancelButton = dialog.getByRole('button', {
  name: en.t('account.connected-apps.remove.cancel'),
});
const confirmButton = dialog.getByRole('button', {
  name: en.t('account.connected-apps.remove.confirm'),
});
const outcomeOf = () =>
  document.querySelector<HTMLElement>('[data-removal-outcome]');

function entryOf(app: ConnectedApp): HTMLElement {
  const entry = document.querySelector<HTMLElement>(
    `[data-connected-app="${app.id}"]`
  );
  if (entry === null) throw new Error(`no entry for ${app.id}`);
  return entry;
}

const isListed = (app: ConnectedApp) =>
  document.querySelector(`[data-connected-app="${app.id}"]`) !== null;

const removeButton = (app: ConnectedApp) =>
  page
    .elementLocator(entryOf(app))
    .getByRole('button', { name: en.t('account.connected-apps.remove') });

const focusInDialog = () =>
  expect
    .poll(() => dialog.element().contains(document.activeElement))
    .toBe(true);

/** The text of the elements an attribute of `element` names by id. */
const named = (element: Element, attribute: string) =>
  (element.getAttribute(attribute) ?? '')
    .split(' ')
    .map((id) => document.getElementById(id)?.textContent)
    .join(' | ');

describe('the connected apps', () => {
  it('leads a verified app with its host, and marks the name it gave itself as its own', async () => {
    await renderPage();
    const entry = entryOf(NOTES);
    const lead = entry.querySelector('h3');
    expect(lead?.textContent).toBe('notes.example.com');
    expect(lead?.querySelector('strong')?.textContent).toBe('example.com');
    expect(entry.textContent).toContain(
      en.t('account.connected-apps.how.published')
    );
    expect(entry.querySelector('[data-declared-name]')?.textContent).toBe(
      'Name given by the app: Example Notes'
    );
    expect(entry.querySelector('[data-new-client]')).toBeNull();
    expect(entry.querySelector('[data-shared-hosting]')).toBeNull();
    // The name comes after what the server verified.
    expect(entry.textContent?.indexOf('Example Notes')).toBeGreaterThan(
      entry.textContent?.indexOf('notes.example.com') ?? Infinity
    );
    // A screen reader hears which app the entry and its button are about.
    const about =
      'notes.example.com | Name given by the app: Example Notes | App ID: https://notes.example.com/client.json';
    expect(named(entry, 'aria-labelledby')).toBe(about);
    expect(named(removeButton(NOTES).element(), 'aria-describedby')).toBe(
      about
    );
  });

  it('shows the whole address of an app’s published details under its host, as text', async () => {
    await renderPage();
    const entry = entryOf(NOTES);
    const id = entry.querySelector('[data-client-id]');
    expect(id?.textContent).toBe(
      'App ID: https://notes.example.com/client.json'
    );
    expect(id?.querySelector('code')?.textContent).toBe(NOTES.clientId);
    const lead = entry.querySelector('h3');
    expect(lead?.textContent).toBe('notes.example.com');
    expect(
      (lead?.compareDocumentPosition(id as Element) ?? 0) &
        Node.DOCUMENT_POSITION_FOLLOWING
    ).not.toBe(0);
    expect(entry.querySelector('a')).toBeNull();
  });

  it('writes out a character of a published app’s id that could hide or reorder text', async () => {
    const app: ConnectedApp = {
      ...NOTES,
      clientId: 'https://notes.example.com/\u202Enosj.tneilc\u200B',
    };
    await renderPage({
      apps: { items: [app], nextCursor: null },
      later: false,
    });
    expect(entryOf(app).querySelector('[data-client-id]')?.textContent).toBe(
      'App ID: https://notes.example.com/\\u{202E}nosj.tneilc\\u{200B}'
    );
    expect(appName(en.t, app)).toBe(
      'notes.example.com (App ID https://notes.example.com/\\u{202E}nosj.tneilc\\u{200B})'
    );
  });

  it('marks a new app that publishes its details, which did not register itself (#1870)', async () => {
    const app: ConnectedApp = { ...NOTES, newClient: true };
    await renderPage({
      apps: { items: [app], nextCursor: null },
      later: false,
    });
    expect(entryOf(app).querySelector('[data-new-client]')?.textContent).toBe(
      'This service first saw this app a short while ago.'
    );
  });

  it('shows no id of an app an admin registered with a domain of its own', async () => {
    await renderPage({
      apps: { items: [DASHBOARD], nextCursor: null },
      later: false,
    });
    const entry = entryOf(DASHBOARD);
    expect(entry.querySelector('h3')?.textContent).toBe(
      'dashboard.example.org'
    );
    expect(entry.querySelector('[data-client-id]')).toBeNull();
    expect(entry.textContent).not.toContain(DASHBOARD.clientId);
    expect(named(entry, 'aria-labelledby')).toBe(
      'dashboard.example.org | Name given by the app: Team Dashboard'
    );
  });

  it('shows an unverified app as unverified, whatever name it gave itself', async () => {
    await renderPage();
    const printer = entryOf(PRINTER);
    expect(printer.querySelector('h3')?.textContent).toBe('Unverified app');
    expect(printer.textContent).toContain(
      en.t('account.connected-apps.how.unverified')
    );
    expect(printer.querySelector('[data-new-client]')?.textContent).toBe(
      en.t('account.connected-apps.new-client')
    );
    // The override is written out, not obeyed.
    expect(printer.querySelector('[data-declared-name] bdi')?.textContent).toBe(
      'Photo \\u{202E}Printer'
    );
    expect(named(removeButton(PRINTER).element(), 'aria-describedby')).toBe(
      'Unverified app | Name given by the app: Photo \\u{202E}Printer | App ID: dcr-1a2b3c4d5e6f'
    );
    const nameless = entryOf(NAMELESS);
    expect(nameless.querySelector('[data-client-id]')?.textContent).toBe(
      'App ID: dcr-7f3a9c1e2b4d'
    );
    expect(named(removeButton(NAMELESS).element(), 'aria-describedby')).toBe(
      'Unverified app | App ID: dcr-7f3a9c1e2b4d'
    );
  });

  it('tells two unverified apps of one name apart, in the list, the dialog and what it says after', async () => {
    const copy: ConnectedApp = {
      ...PRINTER,
      id: '8a425163-7e8f-4a91-8ca3-be2f3a4b5c6d',
      clientId: 'dcr-6f5e4d3c2b1a',
    };
    answering({
      kind: 'done',
      name: 'connectedApps.remove',
      data: { removed: copy.id },
    });
    await renderPage({
      apps: { items: [PRINTER, copy], nextCursor: null },
      later: false,
    });
    expect(named(entryOf(PRINTER), 'aria-labelledby')).not.toBe(
      named(entryOf(copy), 'aria-labelledby')
    );
    await userEvent.click(removeButton(copy));
    await expect.element(dialog).toBeVisible();
    expect(
      dialog.element().querySelector('[data-client-id]')?.textContent
    ).toBe('App ID: dcr-6f5e4d3c2b1a');
    await userEvent.click(confirmButton);
    await expect.poll(() => isListed(copy)).toBe(false);
    expect(isListed(PRINTER)).toBe(true);
    expect(outcomeOf()?.textContent).toContain('App ID dcr-6f5e4d3c2b1a');
  });

  it('tells two apps on one host apart, in the list, the dialog and what it says after', async () => {
    answering({
      kind: 'done',
      name: 'connectedApps.remove',
      data: { removed: NOTES_COPY.id },
    });
    await renderPage({
      apps: { items: [NOTES, NOTES_COPY], nextCursor: null },
      later: false,
    });
    for (const app of [NOTES, NOTES_COPY]) {
      await expect
        .element(
          page.getByRole('listitem', {
            name: `notes.example.com Name given by the app: Example Notes App ID: ${app.clientId}`,
            exact: true,
          })
        )
        .toHaveAttribute('data-connected-app', app.id);
    }
    await userEvent.click(removeButton(NOTES_COPY));
    await expect.element(dialog).toBeVisible();
    expect(
      dialog.element().querySelector('[data-client-id]')?.textContent
    ).toBe('App ID: https://notes.example.com/~someone/client.json');
    await userEvent.click(confirmButton);
    await expect.poll(() => isListed(NOTES_COPY)).toBe(false);
    expect(isListed(NOTES)).toBe(true);
    expect(outcomeOf()?.textContent).toContain(
      'notes.example.com (App ID https://notes.example.com/~someone/client.json)'
    );
  });

  it('warns of a shared hosting address, and shows the app’s whole id', async () => {
    await renderPage();
    const shared = entryOf(SHARED);
    expect(shared.querySelector('[data-client-id]')?.textContent).toBe(
      'App ID: https://quick.pages.example/client.json'
    );
    expect(
      shared.querySelector('[data-shared-hosting]')?.getAttribute('role')
    ).toBe('note');
    expect(shared.textContent).toContain(
      en.t('account.connected-apps.how.operator')
    );
    expect(named(shared, 'aria-labelledby')).toBe(
      'quick.pages.example | App ID: https://quick.pages.example/client.json'
    );
  });

  it('says what each app may do, QAuth’s own scopes in words, and since when', async () => {
    await renderPage();
    const scopes = [...entryOf(NOTES).querySelectorAll('[data-scope]')];
    expect(scopes.map((scope) => scope.textContent)).toEqual([
      'Verify your identity',
      'Keep you signed in when you are not using the app',
      'notes:read',
    ]);
    expect(scopes[2]?.querySelector('code')).not.toBeNull();
    expect(entryOf(NOTES).querySelector('time')?.getAttribute('dateTime')).toBe(
      NOTES.grantedAt
    );
    expect(entryOf(PRINTER).textContent).toContain(
      en.t('account.connected-apps.scopes.none')
    );
  });

  it('says when no app is connected, and links nowhere', async () => {
    const { container } = await renderPage({
      apps: { items: [], nextCursor: null },
      later: false,
    });
    expect(container.textContent).toContain(
      en.t('account.connected-apps.none')
    );
    expect(container.querySelector('a')).toBeNull();
  });

  it('links to the next page and back to the first', async () => {
    const { container } = await renderPage({
      apps: { items: [NOTES], nextCursor: 'bmV4dA' },
      later: true,
    });
    const links = [...container.querySelectorAll('a')].map((link) =>
      link.getAttribute('href')
    );
    expect(links).toEqual(['/connected-apps?cursor=bmV4dA', '/connected-apps']);
  });

  it('never says nothing is connected on one page of several', async () => {
    const { container } = await renderPage({
      apps: { items: [], nextCursor: null },
      later: true,
    });
    expect(container.textContent).not.toContain(
      en.t('account.connected-apps.none')
    );
    expect(container.textContent).toContain(
      en.t('account.connected-apps.none-here')
    );
  });
});

describe('the removal of an app’s access', () => {
  it('asks first, in a dialog that names the app, takes the focus and gives it back', async () => {
    const bodies = answering({ kind: 'closed' });
    await renderPage();
    const opener = removeButton(NOTES);
    await userEvent.click(opener);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.connected-apps.remove.title'));
    expect(
      dialog.element().querySelector('[data-client-lead="verified"]')
        ?.textContent
    ).toBe('notes.example.com');
    await focusInDialog();
    await userEvent.click(cancelButton);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();

    await userEvent.click(opener);
    await focusInDialog();
    await userEvent.keyboard('{Escape}');
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
    expect(isListed(NOTES)).toBe(true);
  });

  it('removes the access, takes the app off the list, and moves the focus to what it says', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'connectedApps.remove',
      data: { removed: NOTES.id },
    });
    await renderPage();
    await userEvent.click(removeButton(NOTES));
    await userEvent.click(confirmButton);
    await expect.poll(() => isListed(NOTES)).toBe(false);
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/',
        action: 'run',
        name: 'connectedApps.remove',
        input: { consentId: NOTES.id },
      },
    ]);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.poll(() => document.activeElement).toBe(outcomeOf());
    expect(outcomeOf()?.textContent).toBe(
      en.t('account.connected-apps.removed', {
        app: 'notes.example.com (App ID https://notes.example.com/client.json)',
      })
    );
    expect(isListed(PRINTER)).toBe(true);
  });

  it('says none is connected once the last one is removed', async () => {
    answering({
      kind: 'done',
      name: 'connectedApps.remove',
      data: { removed: NOTES.id },
    });
    const { container } = await renderPage({
      apps: { items: [NOTES], nextCursor: null },
      later: false,
    });
    await userEvent.click(removeButton(NOTES));
    await userEvent.click(confirmButton);
    await expect
      .poll(() => container.textContent)
      .toContain(en.t('account.connected-apps.none'));
  });

  it('takes an entry that was out of date off the list, and never says its app has no access', async () => {
    answering({
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'connectedApps.remove',
    });
    // The only app listed: allowed again since, it has a newer entry this page does not hold.
    const { container } = await renderPage({
      apps: { items: [NAMELESS], nextCursor: null },
      later: false,
    });
    await userEvent.click(removeButton(NAMELESS));
    await userEvent.click(confirmButton);
    await expect.poll(() => isListed(NAMELESS)).toBe(false);
    expect(outcomeOf()?.textContent).toBe(
      en.t('account.connected-apps.already-removed', {
        app: 'Unverified app (App ID dcr-7f3a9c1e2b4d)',
      })
    );
    expect(container.textContent).not.toContain(
      en.t('account.connected-apps.none')
    );
    expect(container.textContent).toContain(
      en.t('account.connected-apps.none-here')
    );
    await expect.poll(() => document.activeElement).toBe(outcomeOf());
  });

  it('says any other refusal in the dialog, and never calls an undecided removal not made', async () => {
    answering({
      kind: 'refused',
      status: 502,
      code: 'account_api_unavailable',
    });
    await renderPage();
    await userEvent.click(removeButton(NOTES));
    await userEvent.click(confirmButton);
    await expect.element(dialog).toMatchTextContent(
      en.t('account.action.undecided', {
        errorCode: 'account_api_unavailable',
      })
    );
    expect(isListed(NOTES)).toBe(true);
    expect(outcomeOf()).toBeNull();
  });

  it('shows an outcome the checks preview, with nothing sent', async () => {
    const bodies = answering({ kind: 'closed' });
    await renderPage(VIEW, { app: PRINTER, kind: 'removed' });
    expect(outcomeOf()?.textContent).toContain(
      'Unverified app (calls itself Photo \\u{202E}Printer, App ID dcr-1a2b3c4d5e6f)'
    );
    expect(bodies).toEqual([]);
  });
});

describe('appName', () => {
  it('names a verified app by its host first, with its id where the host has many apps, and never an unverified one by its own name alone', () => {
    expect(appName(en.t, NOTES)).toBe(
      'notes.example.com (App ID https://notes.example.com/client.json)'
    );
    expect(appName(en.t, SHARED)).toBe(
      'quick.pages.example (App ID https://quick.pages.example/client.json)'
    );
    expect(appName(en.t, DASHBOARD)).toBe('dashboard.example.org');
    expect(appName(en.t, NAMELESS)).toBe(
      'Unverified app (App ID dcr-7f3a9c1e2b4d)'
    );
    expect(appName(en.t, PRINTER)).toMatch(/^Unverified app \(/);
  });
});

// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { appName, ConnectedAppsPage, type RemovalOutcome } from './connected-apps';
import type { ConnectedApp, ConnectedAppsView } from './connected-apps-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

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

const VIEW: ConnectedAppsView = {
  apps: { items: [NOTES, PRINTER, NAMELESS, SHARED], nextCursor: null },
  later: false,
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

async function renderPage(view: ConnectedAppsView = VIEW, preview?: RemovalOutcome) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <ConnectedAppsPage
          view={view}
          csrf="check"
          {...(preview === undefined ? {} : { preview })}
        />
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
const outcomeOf = () => container.querySelector<HTMLElement>('[data-removal-outcome]');

function entryOf(app: ConnectedApp): HTMLElement {
  const entry = container.querySelector<HTMLElement>(`[data-connected-app="${app.id}"]`);
  if (entry === null) throw new Error(`no entry for ${app.id}`);
  return entry;
}

const isListed = (app: ConnectedApp) =>
  container.querySelector(`[data-connected-app="${app.id}"]`) !== null;

const removeButton = (app: ConnectedApp) =>
  button(en.t('account.connected-apps.remove'), entryOf(app));

const confirmButton = () =>
  button(en.t('account.connected-apps.remove.confirm'), dialogOf() ?? document);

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
    expect(entry.textContent).toContain(en.t('account.connected-apps.how.published'));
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
    const about = 'notes.example.com | Name given by the app: Example Notes';
    expect(named(entry, 'aria-labelledby')).toBe(about);
    expect(named(removeButton(NOTES), 'aria-describedby')).toBe(about);
  });

  it('shows an unverified app as unverified, whatever name it gave itself', async () => {
    await renderPage();
    const printer = entryOf(PRINTER);
    expect(printer.querySelector('h3')?.textContent).toBe('Unverified app');
    expect(printer.textContent).toContain(en.t('account.connected-apps.how.unverified'));
    expect(printer.querySelector('[data-new-client]')?.textContent).toBe(
      en.t('account.connected-apps.new-client')
    );
    // The override is written out, not obeyed.
    expect(printer.querySelector('[data-declared-name] bdi')?.textContent).toBe(
      'Photo \\u{202E}Printer'
    );
    expect(named(removeButton(PRINTER), 'aria-describedby')).toBe(
      'Unverified app | Name given by the app: Photo \\u{202E}Printer | App ID: dcr-1a2b3c4d5e6f'
    );
    const nameless = entryOf(NAMELESS);
    expect(nameless.querySelector('[data-client-id]')?.textContent).toBe(
      'App ID: dcr-7f3a9c1e2b4d'
    );
    expect(named(removeButton(NAMELESS), 'aria-describedby')).toBe(
      'Unverified app | App ID: dcr-7f3a9c1e2b4d'
    );
  });

  it('tells two unverified apps of one name apart, in the list, the dialog and what it says after', async () => {
    const copy: ConnectedApp = {
      ...PRINTER,
      id: '8a425163-7e8f-4a91-8ca3-be2f3a4b5c6d',
      clientId: 'dcr-6f5e4d3c2b1a',
    };
    answering({ kind: 'done', name: 'connectedApps.remove', data: { removed: copy.id } });
    await renderPage({ apps: { items: [PRINTER, copy], nextCursor: null }, later: false });
    expect(named(entryOf(PRINTER), 'aria-labelledby')).not.toBe(
      named(entryOf(copy), 'aria-labelledby')
    );
    await press(removeButton(copy));
    expect(dialogOf()?.querySelector('[data-client-id]')?.textContent).toBe(
      'App ID: dcr-6f5e4d3c2b1a'
    );
    await press(confirmButton());
    await vi.waitFor(() => expect(isListed(copy)).toBe(false));
    expect(isListed(PRINTER)).toBe(true);
    expect(outcomeOf()?.textContent).toContain('App ID dcr-6f5e4d3c2b1a');
  });

  it('warns of a shared hosting address, and shows the app’s whole id', async () => {
    await renderPage();
    const shared = entryOf(SHARED);
    expect(shared.querySelector('[data-client-id]')?.textContent).toBe(
      'App ID: https://quick.pages.example/client.json'
    );
    // A verified host of its own tells an app apart.
    expect(entryOf(NOTES).querySelector('[data-client-id]')).toBeNull();
    expect(shared.querySelector('[data-shared-hosting]')?.getAttribute('role')).toBe('note');
    expect(shared.textContent).toContain(en.t('account.connected-apps.how.operator'));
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
    expect(entryOf(NOTES).querySelector('time')?.getAttribute('dateTime')).toBe(NOTES.grantedAt);
    expect(entryOf(PRINTER).textContent).toContain(en.t('account.connected-apps.scopes.none'));
  });

  it('says when no app is connected, and links nowhere', async () => {
    await renderPage({ apps: { items: [], nextCursor: null }, later: false });
    expect(container.textContent).toContain(en.t('account.connected-apps.none'));
    expect(container.querySelector('a')).toBeNull();
  });

  it('links to the next page and back to the first', async () => {
    await renderPage({ apps: { items: [NOTES], nextCursor: 'bmV4dA' }, later: true });
    const links = [...container.querySelectorAll('a')].map((link) => link.getAttribute('href'));
    expect(links).toEqual(['/connected-apps?cursor=bmV4dA', '/connected-apps']);
  });

  it('never says nothing is connected on one page of several', async () => {
    await renderPage({ apps: { items: [], nextCursor: null }, later: true });
    expect(container.textContent).not.toContain(en.t('account.connected-apps.none'));
    expect(container.textContent).toContain(en.t('account.connected-apps.none-here'));
  });
});

describe('the removal of an app’s access', () => {
  it('asks first, in a dialog that names the app, takes the focus and gives it back', async () => {
    const bodies = answering({ kind: 'closed' });
    await renderPage();
    const opener = removeButton(NOTES);
    await press(opener);
    const dialog = dialogOf();
    expect(dialog?.textContent).toContain(en.t('account.connected-apps.remove.title'));
    expect(dialog?.querySelector('[data-client-lead="verified"]')?.textContent).toBe(
      'notes.example.com'
    );
    await vi.waitFor(() => expect(dialog?.contains(document.activeElement)).toBe(true));
    await press(button(en.t('account.connected-apps.remove.cancel'), dialog ?? document));
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));

    await press(opener);
    await act(async () => {
      document.activeElement?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })
      );
    });
    await settle();
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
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
    await press(removeButton(NOTES));
    await press(confirmButton());
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/',
        action: 'run',
        name: 'connectedApps.remove',
        input: { consentId: NOTES.id },
      },
    ]);
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(isListed(NOTES)).toBe(false));
    await vi.waitFor(() => expect(document.activeElement).toBe(outcomeOf()));
    expect(outcomeOf()?.textContent).toBe(
      en.t('account.connected-apps.removed', { app: 'notes.example.com' })
    );
    expect(isListed(PRINTER)).toBe(true);
  });

  it('says none is connected once the last one is removed', async () => {
    answering({ kind: 'done', name: 'connectedApps.remove', data: { removed: NOTES.id } });
    await renderPage({ apps: { items: [NOTES], nextCursor: null }, later: false });
    await press(removeButton(NOTES));
    await press(confirmButton());
    await vi.waitFor(() =>
      expect(container.textContent).toContain(en.t('account.connected-apps.none'))
    );
  });

  it('takes an entry that was out of date off the list, and never says its app has no access', async () => {
    answering({ kind: 'refused', status: 404, code: 'not_found', name: 'connectedApps.remove' });
    // The only app listed: allowed again since, it has a newer entry this page does not hold.
    await renderPage({ apps: { items: [NAMELESS], nextCursor: null }, later: false });
    await press(removeButton(NAMELESS));
    await press(confirmButton());
    await vi.waitFor(() => expect(isListed(NAMELESS)).toBe(false));
    expect(outcomeOf()?.textContent).toBe(
      en.t('account.connected-apps.already-removed', {
        app: 'Unverified app (App ID dcr-7f3a9c1e2b4d)',
      })
    );
    expect(container.textContent).not.toContain(en.t('account.connected-apps.none'));
    expect(container.textContent).toContain(en.t('account.connected-apps.none-here'));
    await vi.waitFor(() => expect(document.activeElement).toBe(outcomeOf()));
  });

  it('says any other refusal in the dialog, and never calls an undecided removal not made', async () => {
    answering({ kind: 'refused', status: 502, code: 'account_api_unavailable' });
    await renderPage();
    await press(removeButton(NOTES));
    await press(confirmButton());
    expect(dialogOf()?.textContent).toContain(
      en.t('account.action.undecided', { errorCode: 'account_api_unavailable' })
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
  it('names a verified app by its host, and never an unverified one by its own name alone', () => {
    expect(appName(en.t, NOTES)).toBe('notes.example.com');
    expect(appName(en.t, NAMELESS)).toBe('Unverified app (App ID dcr-7f3a9c1e2b4d)');
    expect(appName(en.t, PRINTER)).toMatch(/^Unverified app \(/);
  });
});

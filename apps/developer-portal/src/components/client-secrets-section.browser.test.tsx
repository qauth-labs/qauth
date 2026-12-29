import { beforeEach, describe, expect, it, type Mock, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ClientSecret, OAuthClient } from '../server/auth-server-client';

const { listClientSecretsFn, addClientSecretFn, retireClientSecretFn } =
  vi.hoisted(() => ({
    listClientSecretsFn: vi.fn(),
    addClientSecretFn: vi.fn(),
    retireClientSecretFn: vi.fn(),
  }));

vi.mock('../server/actions/client-secrets', () => ({
  listClientSecretsFn,
  addClientSecretFn,
  retireClientSecretFn,
}));

import { ClientSecretsSection } from './client-secrets-section';

let onUnauthenticated: Mock<() => void>;

const OLD: ClientSecret = {
  id: 'secret-1',
  label: 'Old',
  createdAt: 1_700_000_000_000,
  lastUsedAt: 1_700_000_500_000,
};
const NEW: ClientSecret = {
  id: 'secret-2',
  label: 'New',
  createdAt: 1_700_001_000_000,
  lastUsedAt: null,
};

const CLIENT: OAuthClient = {
  id: 'client-uuid',
  clientId: 'app-123',
  name: 'My App',
  description: null,
  redirectUris: [],
  scopes: [],
  grantTypes: ['client_credentials'],
  responseTypes: [],
  tokenEndpointAuthMethod: 'client_secret_basic',
  enabled: true,
  requirePkce: true,
  environment: 'production',
  staticApiKeysAllowed: false,
  createdAt: 1700,
  updatedAt: null,
  lastUsedAt: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  onUnauthenticated = vi.fn<() => void>();
});

function held(...secrets: ClientSecret[]) {
  listClientSecretsFn.mockResolvedValue({ ok: true, data: { secrets } });
}

async function renderSection() {
  await render(
    <ClientSecretsSection
      client={CLIENT}
      onUnauthenticated={onUnauthenticated}
    />
  );
}

/** The page's whole text: dialogs render in a portal on `document.body`. */
const text = () => document.body.textContent ?? '';

const addSecret = page.getByRole('button', { name: 'Add a secret' });
/** Every button that retires: one of each row, and the confirmation's. */
const retireButtons = page.getByRole('button', { name: /^Retire/ });
const retireOld = page.getByRole('button', { name: 'Retire Old' });
const dialog = page.getByRole('alertdialog');
const confirmRetire = dialog.getByRole('button', { name: 'Retire secret' });
const labelField = page.getByRole('textbox');

describe('ClientSecretsSection (#606)', () => {
  it('lists each secret with its label, creation and last use, and never a value', async () => {
    held(NEW, OLD);
    await renderSection();

    await expect.poll(text).toContain('Old');
    expect(text()).toContain('New');
    expect(text()).toContain(
      `Last used ${new Date(OLD.lastUsedAt as number).toLocaleString()}`
    );
    expect(text()).toContain('Last used Never');
  });

  it('offers no retire for the only secret, and says why', async () => {
    held(OLD);
    await renderSection();

    await expect.poll(text).toContain('add another before you retire it');
    expect(retireButtons.elements()).toHaveLength(0);
    await expect.element(addSecret).toBeInTheDocument();
  });

  it('offers no add while two are held, and says why', async () => {
    held(NEW, OLD);
    await renderSection();

    await expect.poll(text).toContain('Retire one before you add another.');
    expect(addSecret.query()).toBeNull();
    expect(retireButtons.elements().map((found) => found.textContent)).toEqual([
      'Retire',
      'Retire',
    ]);
  });

  it('adds a secret with its label and shows the value once', async () => {
    held(OLD);
    addClientSecretFn.mockResolvedValue({
      ok: true,
      data: { ...NEW, clientSecret: 'shown-once' },
    });
    await renderSection();

    await userEvent.fill(labelField, '  December  ');
    await userEvent.click(addSecret);

    await expect.poll(text).toContain('shown-once');
    expect(addClientSecretFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', label: 'December' },
    });
    expect(text()).toContain('app-123');
  });

  it('refuses a label with an invisible formatting character before it calls the server', async () => {
    held(OLD);
    await renderSection();

    await userEvent.fill(labelField, 'prod\u202Eved');
    await userEvent.click(addSecret);

    await expect.poll(text).toContain('invisible formatting characters');
    expect(addClientSecretFn).not.toHaveBeenCalled();
    await expect.element(addSecret).toBeInTheDocument();
  });

  it('names the limit when the server refuses a third secret', async () => {
    held(OLD);
    addClientSecretFn.mockResolvedValue({
      ok: false,
      error: { code: 'CONFLICT', message: 'two', status: 409 },
    });
    await renderSection();

    await userEvent.click(addSecret);

    await expect.poll(text).toContain('This client holds two secrets already.');
    expect(text()).not.toContain('changed since you opened it');
  });

  it('retires a secret after a confirmation that names its last use, then reloads', async () => {
    held(NEW, OLD);
    retireClientSecretFn.mockResolvedValue({ ok: true, data: null });
    await renderSection();

    await userEvent.click(retireOld);
    await expect.poll(text).toContain('Retire this secret?');
    expect(text()).toContain(
      `last used ${new Date(OLD.lastUsedAt as number).toLocaleString()}`
    );
    held(NEW);
    await userEvent.click(confirmRetire);

    await expect.element(dialog).not.toBeInTheDocument();
    expect(retireClientSecretFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', secretId: 'secret-1' },
    });
    await vi.waitFor(() =>
      expect(listClientSecretsFn).toHaveBeenCalledTimes(2)
    );
    expect(text()).not.toContain('Retire this secret?');
  });

  it('names the only secret when the server refuses to retire it', async () => {
    held(NEW, OLD);
    retireClientSecretFn.mockResolvedValue({
      ok: false,
      error: { code: 'CONFLICT', message: 'last', status: 409 },
    });
    await renderSection();

    await userEvent.click(retireOld);
    await userEvent.click(confirmRetire);

    await expect.poll(text).toContain("This is the client's only secret.");
  });

  it('hands an expired session to the page', async () => {
    listClientSecretsFn.mockResolvedValue({
      ok: false,
      error: { code: 'UNAUTHENTICATED', message: 'x', status: 401 },
    });
    await renderSection();

    await vi.waitFor(() => expect(onUnauthenticated).toHaveBeenCalledOnce());
  });
});

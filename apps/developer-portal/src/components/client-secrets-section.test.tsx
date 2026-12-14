// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, type Mock, vi } from 'vitest';

import type { ClientSecret, OAuthClient } from '../server/auth-server-client';

const { listClientSecretsFn, addClientSecretFn, retireClientSecretFn } = vi.hoisted(() => ({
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

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let container: HTMLDivElement;
let root: Root;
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
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  vi.clearAllMocks();
  onUnauthenticated = vi.fn<() => void>();
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
});

function held(...secrets: ClientSecret[]) {
  listClientSecretsFn.mockResolvedValue({ ok: true, data: { secrets } });
}

async function render() {
  await act(async () => {
    root.render(<ClientSecretsSection client={CLIENT} onUnauthenticated={onUnauthenticated} />);
  });
  await act(async () => {
    await Promise.resolve();
  });
}

function text(): string {
  return document.body.textContent ?? '';
}

function button(label: string): HTMLButtonElement | undefined {
  return [...document.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === label
  );
}

async function click(found: HTMLButtonElement | undefined) {
  if (found === undefined) throw new Error(`no such button in ${text()}`);
  await act(async () => {
    found.click();
  });
  await act(async () => {
    await Promise.resolve();
  });
}

function typeLabel(value: string) {
  const input = container.querySelector('#client-secret-label') as HTMLInputElement;
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  act(() => {
    setValue?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

describe('ClientSecretsSection (#606)', () => {
  it('lists each secret with its label, creation and last use, and never a value', async () => {
    held(NEW, OLD);
    await render();

    expect(text()).toContain('Old');
    expect(text()).toContain('New');
    expect(text()).toContain(`Last used ${new Date(OLD.lastUsedAt as number).toLocaleString()}`);
    expect(text()).toContain('Last used Never');
  });

  it('offers no retire for the only secret, and says why', async () => {
    held(OLD);
    await render();

    expect(button('Retire')).toBeUndefined();
    expect(text()).toContain('add another before you retire it');
    expect(button('Add a secret')).toBeDefined();
  });

  it('offers no add while two are held, and says why', async () => {
    held(NEW, OLD);
    await render();

    expect(button('Add a secret')).toBeUndefined();
    expect(text()).toContain('Retire one before you add another.');
    expect(
      [...document.querySelectorAll('button')].filter((b) => b.textContent === 'Retire')
    ).toHaveLength(2);
  });

  it('adds a secret with its label and shows the value once', async () => {
    held(OLD);
    addClientSecretFn.mockResolvedValue({ ok: true, data: { ...NEW, clientSecret: 'shown-once' } });
    await render();

    typeLabel('  December  ');
    await click(button('Add a secret'));

    expect(addClientSecretFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', label: 'December' },
    });
    expect(text()).toContain('shown-once');
    expect(text()).toContain('app-123');
  });

  it('refuses a label with an invisible formatting character before it calls the server', async () => {
    held(OLD);
    await render();

    typeLabel('prod\u202Eved');
    await click(button('Add a secret'));

    expect(addClientSecretFn).not.toHaveBeenCalled();
    expect(text()).toContain('invisible formatting characters');
    expect(button('Add a secret')).toBeDefined();
  });

  it('names the limit when the server refuses a third secret', async () => {
    held(OLD);
    addClientSecretFn.mockResolvedValue({
      ok: false,
      error: { code: 'CONFLICT', message: 'two', status: 409 },
    });
    await render();

    await click(button('Add a secret'));

    expect(text()).toContain('This client holds two secrets already.');
    expect(text()).not.toContain('changed since you opened it');
  });

  it('retires a secret after a confirmation that names its last use, then reloads', async () => {
    held(NEW, OLD);
    retireClientSecretFn.mockResolvedValue({ ok: true, data: null });
    await render();

    await click(
      [...document.querySelectorAll('button')].find(
        (candidate) => candidate.getAttribute('aria-label') === 'Retire Old'
      )
    );
    expect(text()).toContain('Retire this secret?');
    expect(text()).toContain(`last used ${new Date(OLD.lastUsedAt as number).toLocaleString()}`);
    held(NEW);
    await click(button('Retire secret'));

    expect(retireClientSecretFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', secretId: 'secret-1' },
    });
    expect(listClientSecretsFn).toHaveBeenCalledTimes(2);
    expect(text()).not.toContain('Retire this secret?');
  });

  it('names the only secret when the server refuses to retire it', async () => {
    held(NEW, OLD);
    retireClientSecretFn.mockResolvedValue({
      ok: false,
      error: { code: 'CONFLICT', message: 'last', status: 409 },
    });
    await render();

    await click(
      [...document.querySelectorAll('button')].find(
        (candidate) => candidate.getAttribute('aria-label') === 'Retire Old'
      )
    );
    await click(button('Retire secret'));

    expect(text()).toContain("This is the client's only secret.");
  });

  it('hands an expired session to the page', async () => {
    listClientSecretsFn.mockResolvedValue({
      ok: false,
      error: { code: 'UNAUTHENTICATED', message: 'x', status: 401 },
    });
    await render();

    expect(onUnauthenticated).toHaveBeenCalledOnce();
  });
});

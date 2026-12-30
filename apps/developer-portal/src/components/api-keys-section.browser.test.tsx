import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { OAuthClient } from '../server/auth-server-client';

// Server-function mocks. Each test sets the resolved value it needs.
const { listApiKeysFn, createApiKeyFn, revokeApiKeyFn } = vi.hoisted(() => ({
  listApiKeysFn: vi.fn(),
  createApiKeyFn: vi.fn(),
  revokeApiKeyFn: vi.fn(),
}));

vi.mock('../server/actions/api-keys', () => ({
  listApiKeysFn,
  createApiKeyFn,
  revokeApiKeyFn,
}));

import { ApiKeysSection } from './api-keys-section';

beforeEach(() => {
  vi.clearAllMocks();
  // Default: an empty key list resolves immediately.
  listApiKeysFn.mockResolvedValue({ ok: true, data: { apiKeys: [] } });
});

function makeClient(overrides: Partial<OAuthClient> = {}): OAuthClient {
  return {
    id: 'client-uuid',
    clientId: 'app-123',
    name: 'My App',
    description: null,
    redirectUris: [],
    scopes: [],
    grantTypes: ['authorization_code'],
    responseTypes: ['code'],
    tokenEndpointAuthMethod: 'client_secret_post',
    enabled: true,
    requirePkce: true,
    environment: 'development',
    staticApiKeysAllowed: true,
    createdAt: 1700,
    updatedAt: null,
    lastUsedAt: null,
    ...overrides,
  };
}

async function renderSection(client: OAuthClient) {
  await render(<ApiKeysSection client={client} onUnauthenticated={vi.fn()} />);
}

/** The page's whole text: dialogs render in a portal on `document.body`. */
const text = () => document.body.textContent ?? '';

const keyName = page.getByRole('textbox', { name: 'Key name' });
const create = page.getByRole('button', { name: 'Create API key' });
const revoke = page.getByRole('button', { name: 'Revoke' });

describe('ApiKeysSection environment gating', () => {
  it('shows the create form for a development client', async () => {
    await renderSection(
      makeClient({ environment: 'development', staticApiKeysAllowed: true })
    );
    await expect.element(create).toBeVisible();
    expect(document.querySelector('#api-key-name')).not.toBeNull();
    expect(text()).toContain('Create API key');
  });

  it('shows client_credentials guidance (no form) for a production client', async () => {
    await renderSection(
      makeClient({ environment: 'production', staticApiKeysAllowed: false })
    );
    await expect.element(page.getByRole('note')).toBeVisible();
    expect(document.querySelector('#api-key-name')).toBeNull();
    expect(text()).toContain('client_credentials');
    expect(text()).toContain('production');
  });
});

describe('ApiKeysSection create flow', () => {
  it('reveals the one-time plaintext key after creation, with a warning', async () => {
    createApiKeyFn.mockResolvedValue({
      ok: true,
      data: {
        id: 'key-1',
        clientId: 'client-uuid',
        name: 'Local dev',
        prefix: 'qauth_abcd',
        last4: 'wxyz',
        createdAt: 1700,
        lastUsedAt: null,
        revokedAt: null,
        key: 'qauth_abcd_thefullplaintextsecret',
      },
    });

    await renderSection(makeClient());
    await userEvent.fill(keyName, 'Local dev');
    await userEvent.click(create);

    await expect.poll(text).toContain('qauth_abcd_thefullplaintextsecret');
    expect(createApiKeyFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', name: 'Local dev' },
    });
    expect(text()).toContain('not');
    expect(text()).toContain('shown again');

    // The key goes before the browser keeps the page for Back: nothing runs after the event.
    window.dispatchEvent(new Event('pagehide'));
    expect(document.documentElement.outerHTML).not.toContain(
      'thefullplaintextsecret'
    );
    expect(text()).toContain('The key is no longer shown.');
  });

  it('shows client_credentials guidance when the mint endpoint returns 403 (defense-in-depth)', async () => {
    // A stale gate flag: the UI believed keys were allowed, but the backend
    // refuses with FORBIDDEN. The error must still steer to client_credentials.
    createApiKeyFn.mockResolvedValue({
      ok: false,
      error: { code: 'FORBIDDEN', message: 'forbidden', status: 403 },
    });

    await renderSection(makeClient());
    await userEvent.fill(keyName, 'Local dev');
    await userEvent.click(create);

    await expect.poll(text).toContain('client_credentials');
    // No reveal dialog — nothing was created.
    expect(text()).not.toContain('shown again');
  });
});

describe('ApiKeysSection revoke flow', () => {
  it('confirms and calls revokeApiKeyFn for an active key', async () => {
    listApiKeysFn.mockResolvedValue({
      ok: true,
      data: {
        apiKeys: [
          {
            id: 'key-1',
            clientId: 'client-uuid',
            name: 'Local dev',
            prefix: 'qauth_abcd',
            last4: 'wxyz',
            createdAt: 1700,
            lastUsedAt: null,
            revokedAt: null,
          },
        ],
      },
    });
    revokeApiKeyFn.mockResolvedValue({
      ok: true,
      data: {
        id: 'key-1',
        clientId: 'client-uuid',
        name: 'Local dev',
        prefix: 'qauth_abcd',
        last4: 'wxyz',
        createdAt: 1700,
        lastUsedAt: null,
        revokedAt: 1800,
      },
    });

    await renderSection(makeClient());

    // The masked list renders prefix…last4.
    await expect.poll(text).toContain('qauth_abcd');

    // Open the confirm dialog.
    await userEvent.click(revoke);
    await expect.poll(text).toContain('Revoke this API key?');

    // Confirm.
    await userEvent.click(
      page.getByRole('alertdialog').getByRole('button', { name: 'Revoke key' })
    );

    await vi.waitFor(() =>
      expect(revokeApiKeyFn).toHaveBeenCalledWith({
        data: { clientId: 'client-uuid', keyId: 'key-1' },
      })
    );
  });

  it('marks revoked keys and offers no revoke button for them', async () => {
    listApiKeysFn.mockResolvedValue({
      ok: true,
      data: {
        apiKeys: [
          {
            id: 'key-2',
            clientId: 'client-uuid',
            name: 'Old key',
            prefix: 'qauth_dead',
            last4: 'beef',
            createdAt: 1600,
            lastUsedAt: null,
            revokedAt: 1700,
          },
        ],
      },
    });

    await renderSection(makeClient());

    await expect.poll(text).toContain('Revoked');
    expect(revoke.query()).toBeNull();
  });
});

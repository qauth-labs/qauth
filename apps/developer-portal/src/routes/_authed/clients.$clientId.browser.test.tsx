import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { OAuthClient } from '../../server/auth-server-client';

vi.mock('../../server/actions/clients', () => ({
  getClientFn: vi.fn(),
  updateClientFn: vi.fn(),
  deleteClientFn: vi.fn(),
}));

// The page renders ApiKeysSection; its server actions never answer here.
vi.mock('../../server/actions/api-keys', () => ({
  listApiKeysFn: vi.fn(() => new Promise(() => undefined)),
  createApiKeyFn: vi.fn(),
  revokeApiKeyFn: vi.fn(),
}));

vi.mock('../../server/actions/client-secrets', () => ({
  listClientSecretsFn: vi.fn(),
  addClientSecretFn: vi.fn(),
  retireClientSecretFn: vi.fn(),
}));

// And ClientSessionsSection (#625); its lists never answer here.
vi.mock('../../server/actions/client-sessions', () => ({
  listClientRefreshFamiliesFn: vi.fn(() => new Promise(() => undefined)),
  revokeClientRefreshFamilyFn: vi.fn(),
  listClientSessionsFn: vi.fn(() => new Promise(() => undefined)),
  endClientSessionFn: vi.fn(),
  revokeAllClientAccessFn: vi.fn(),
}));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: vi.fn(() => ({ navigate: vi.fn() })),
    Link: ({ children }: { children: React.ReactNode }) => (
      <span>{children}</span>
    ),
  };
});

import {
  addClientSecretFn,
  listClientSecretsFn,
} from '../../server/actions/client-secrets';
import { getClientFn } from '../../server/actions/clients';
import { Route } from './clients.$clientId';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const CLIENT: OAuthClient = {
  id: 'row-1',
  clientId: 'app-1',
  name: 'My app',
  description: null,
  redirectUris: ['https://app.example.com/cb'],
  scopes: ['openid'],
  grantTypes: ['authorization_code'],
  responseTypes: ['code'],
  tokenEndpointAuthMethod: 'client_secret_basic',
  enabled: true,
  suspended: false,
  requirePkce: true,
  environment: 'production',
  staticApiKeysAllowed: false,
  createdAt: 1_700_000_000_000,
  updatedAt: 1_700_000_000_000,
  lastUsedAt: null,
  etag: '"v1"',
};

const OLD_SECRET = {
  id: 'secret-1',
  label: 'Secret 2026-10-01',
  createdAt: 1_700_000_000_000,
  lastUsedAt: 1_700_000_500_000,
};
const NEW_SECRET = {
  id: 'secret-2',
  label: 'December',
  createdAt: 1_700_001_000_000,
  lastUsedAt: null,
};

beforeEach(() => {
  vi.spyOn(Route, 'useParams').mockReturnValue({ clientId: 'row-1' } as never);
  vi.mocked(getClientFn).mockReset();
  vi.mocked(listClientSecretsFn).mockReset();
  vi.mocked(addClientSecretFn).mockReset();
});

/** The page's whole text: dialogs render in a portal on `document.body`. */
const text = () => document.body.textContent ?? '';

async function nextFrame() {
  await new Promise((resolve) => requestAnimationFrame(resolve));
}

async function renderPage(client: OAuthClient) {
  vi.mocked(getClientFn).mockResolvedValue({ ok: true, data: client } as never);
  await render(<PageComponent />);
}

describe('ClientDetailsPage — credentials (#606)', () => {
  it('shows a confidential client its secrets, with no regenerate button', async () => {
    vi.mocked(listClientSecretsFn).mockResolvedValue({
      ok: true,
      data: { secrets: [OLD_SECRET] },
    } as never);
    await renderPage(CLIENT);

    await expect.poll(text).toContain('Secret 2026-10-01');
    expect(text()).toContain('Credentials');
    expect(listClientSecretsFn).toHaveBeenCalledWith({
      data: { clientId: 'row-1' },
    });
    expect(page.getByRole('button', { name: /Regenerate/ }).query()).toBeNull();
  });

  it('shows no Credentials section for a public client', async () => {
    await renderPage({ ...CLIENT, tokenEndpointAuthMethod: 'none' });

    await expect.poll(text).toContain('Public client — no secret.');
    expect(text()).not.toContain('Credentials');
    expect(listClientSecretsFn).not.toHaveBeenCalled();
  });

  it('reveals a new secret once, then puts focus on the list that now holds it', async () => {
    vi.mocked(listClientSecretsFn)
      .mockResolvedValueOnce({
        ok: true,
        data: { secrets: [OLD_SECRET] },
      } as never)
      .mockResolvedValue({
        ok: true,
        data: { secrets: [NEW_SECRET, OLD_SECRET] },
      } as never);
    vi.mocked(addClientSecretFn).mockResolvedValue({
      ok: true,
      data: { ...NEW_SECRET, clientSecret: 'the-new-secret' },
    } as never);
    await renderPage(CLIENT);

    await userEvent.click(page.getByRole('button', { name: 'Add a secret' }));
    await expect.poll(text).toContain('the-new-secret');
    expect(addClientSecretFn).toHaveBeenCalledWith({
      data: { clientId: 'row-1' },
    });
    await userEvent.click(
      page.getByRole('button', { name: "I've stored the secret" })
    );

    // Two are held: the add form gives way to the note.
    await expect.poll(text).toContain('Retire one before you add another.');
    await expect.element(page.getByRole('dialog')).not.toBeInTheDocument();
    expect(text()).not.toContain('the-new-secret');
    expect(text()).toContain('December');
    // A closing dialog gives the focus back a frame later: it must not take it from the list.
    await nextFrame();
    await nextFrame();
    await expect
      .element(page.getByRole('list', { name: 'Client secrets' }))
      .toHaveFocus();
  });
});

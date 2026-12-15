// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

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
  const actual = await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: vi.fn(() => ({ navigate: vi.fn() })),
    Link: ({ children }: { children: React.ReactNode }) => <span>{children}</span>,
  };
});

import { addClientSecretFn, listClientSecretsFn } from '../../server/actions/client-secrets';
import { getClientFn } from '../../server/actions/clients';
import { Route } from './clients.$clientId';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

vi.spyOn(Route, 'useParams').mockReturnValue({ clientId: 'row-1' } as never);
const PageComponent = Route.options.component as NonNullable<typeof Route.options.component>;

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

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  vi.mocked(getClientFn).mockReset();
  vi.mocked(listClientSecretsFn).mockReset();
  vi.mocked(addClientSecretFn).mockReset();
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
});

function button(label: string): HTMLButtonElement {
  const found = [...document.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === label
  );
  if (found === undefined) throw new Error(`no button "${label}" in ${document.body.textContent}`);
  return found;
}

async function click(label: string) {
  await act(async () => {
    button(label).click();
  });
}

async function nextFrame() {
  await act(async () => {
    await new Promise((resolve) => requestAnimationFrame(() => resolve(undefined)));
  });
}

async function renderPage(client: OAuthClient) {
  vi.mocked(getClientFn).mockResolvedValue({ ok: true, data: client } as never);
  await act(async () => {
    root.render(<PageComponent />);
  });
  await act(async () => {
    await Promise.resolve();
  });
}

describe('ClientDetailsPage — credentials (#606)', () => {
  it('shows a confidential client its secrets, with no regenerate button', async () => {
    vi.mocked(listClientSecretsFn).mockResolvedValue({
      ok: true,
      data: { secrets: [OLD_SECRET] },
    } as never);
    await renderPage(CLIENT);

    expect(document.body.textContent).toContain('Credentials');
    expect(document.body.textContent).toContain('Secret 2026-10-01');
    expect(listClientSecretsFn).toHaveBeenCalledWith({ data: { clientId: 'row-1' } });
    expect(() => button('Regenerate')).toThrow();
  });

  it('shows no Credentials section for a public client', async () => {
    await renderPage({ ...CLIENT, tokenEndpointAuthMethod: 'none' });

    expect(document.body.textContent).toContain('Public client — no secret.');
    expect(document.body.textContent).not.toContain('Credentials');
    expect(listClientSecretsFn).not.toHaveBeenCalled();
  });

  it('reveals a new secret once, then puts focus on the list that now holds it', async () => {
    vi.mocked(listClientSecretsFn)
      .mockResolvedValueOnce({ ok: true, data: { secrets: [OLD_SECRET] } } as never)
      .mockResolvedValue({ ok: true, data: { secrets: [NEW_SECRET, OLD_SECRET] } } as never);
    vi.mocked(addClientSecretFn).mockResolvedValue({
      ok: true,
      data: { ...NEW_SECRET, clientSecret: 'the-new-secret' },
    } as never);
    await renderPage(CLIENT);

    button('Add a secret').focus();
    await click('Add a secret');
    expect(addClientSecretFn).toHaveBeenCalledWith({ data: { clientId: 'row-1' } });
    expect(document.body.textContent).toContain('the-new-secret');
    await nextFrame();
    button("I've stored the secret").focus();
    await click("I've stored the secret");
    await nextFrame();
    await nextFrame();

    expect(document.body.textContent).not.toContain('the-new-secret');
    expect(document.body.textContent).toContain('December');
    expect(document.activeElement).toBe(document.querySelector('ul[aria-label="Client secrets"]'));
    // Two are held: the add form gives way to the note.
    expect(document.body.textContent).toContain('Retire one before you add another.');
  });
});

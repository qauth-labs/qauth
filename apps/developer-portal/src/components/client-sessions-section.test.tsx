// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, type Mock, vi } from 'vitest';

import type { ClientRefreshFamily, ClientSession, OAuthClient } from '../server/auth-server-client';

const {
  listClientRefreshFamiliesFn,
  revokeClientRefreshFamilyFn,
  listClientSessionsFn,
  endClientSessionFn,
  revokeAllClientAccessFn,
} = vi.hoisted(() => ({
  listClientRefreshFamiliesFn: vi.fn(),
  revokeClientRefreshFamilyFn: vi.fn(),
  listClientSessionsFn: vi.fn(),
  endClientSessionFn: vi.fn(),
  revokeAllClientAccessFn: vi.fn(),
}));

vi.mock('../server/actions/client-sessions', () => ({
  listClientRefreshFamiliesFn,
  revokeClientRefreshFamilyFn,
  listClientSessionsFn,
  endClientSessionFn,
  revokeAllClientAccessFn,
}));

import { ClientSessionsSection } from './client-sessions-section';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let container: HTMLDivElement;
let root: Root;
let onUnauthenticated: Mock<() => void>;

const ADA = { id: '0190a000-0000-7000-8000-000000000001', displayName: 'Ada Lovelace' };
const NAMELESS = { id: '0190a000-0000-7000-8000-000000000002', displayName: null };

const ADA_FAMILY: ClientRefreshFamily = {
  familyId: 'family-1',
  user: ADA,
  scopes: ['openid', 'profile'],
  createdAt: 1_700_000_000_000,
  lastUsedAt: 1_700_000_500_000,
  expiresAt: 1_700_100_000_000,
};
const NAMELESS_FAMILY: ClientRefreshFamily = {
  familyId: 'family-2',
  user: NAMELESS,
  scopes: [],
  createdAt: 1_700_001_000_000,
  lastUsedAt: null,
  expiresAt: 1_700_101_000_000,
};
const ADA_SESSION: ClientSession = {
  sessionId: 'session-1',
  user: ADA,
  signedInAt: 1_700_000_000_000,
  firstSeenAt: 1_700_000_100_000,
  expiresAt: 1_700_050_000_000,
};

const CLIENT: OAuthClient = {
  id: 'client-uuid',
  clientId: 'app-123',
  name: 'My App',
  description: null,
  redirectUris: ['https://app.example.com/cb'],
  scopes: ['openid'],
  grantTypes: ['authorization_code', 'refresh_token'],
  responseTypes: ['code'],
  tokenEndpointAuthMethod: 'none',
  enabled: true,
  suspended: false,
  requirePkce: true,
  environment: 'production',
  staticApiKeysAllowed: false,
  createdAt: 1700,
  updatedAt: 1700,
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

function held(
  families: ClientRefreshFamily[],
  sessions: ClientSession[],
  cursors: { families?: string; sessions?: string } = {}
) {
  listClientRefreshFamiliesFn.mockResolvedValue({
    ok: true,
    data: { items: families, nextCursor: cursors.families ?? null },
  });
  listClientSessionsFn.mockResolvedValue({
    ok: true,
    data: { items: sessions, nextCursor: cursors.sessions ?? null },
  });
}

async function settle() {
  await act(async () => {
    await Promise.resolve();
  });
}

async function render() {
  await act(async () => {
    root.render(<ClientSessionsSection client={CLIENT} onUnauthenticated={onUnauthenticated} />);
  });
  await settle();
}

function text(): string {
  return document.body.textContent ?? '';
}

function button(label: string): HTMLButtonElement | undefined {
  return [...document.querySelectorAll('button')].find(
    (candidate) =>
      candidate.textContent?.trim() === label || candidate.getAttribute('aria-label') === label
  );
}

async function click(found: HTMLButtonElement | undefined) {
  if (found === undefined) throw new Error(`no such button in ${text()}`);
  await act(async () => {
    found.click();
  });
  await settle();
}

function typeConfirmation(value: string) {
  const input = document.querySelector('#client-sessions-confirm') as HTMLInputElement;
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  act(() => {
    setValue?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

describe('ClientSessionsSection (#625)', () => {
  it('lists sessions and refresh tokens by display name and opaque id, and never an address', async () => {
    held([ADA_FAMILY, NAMELESS_FAMILY], [ADA_SESSION]);
    await render();

    expect(listClientSessionsFn).toHaveBeenCalledWith({ data: { clientId: 'client-uuid' } });
    expect(listClientRefreshFamiliesFn).toHaveBeenCalledWith({ data: { clientId: 'client-uuid' } });
    expect(text()).toContain('Ada Lovelace');
    expect(text()).toContain(ADA.id);
    expect(text()).toContain('Unnamed user');
    expect(text()).toContain(NAMELESS.id);
    expect(text()).toContain('openid profile');
    expect(text()).toContain('Last refreshed Not yet');
    expect(text()).not.toContain('@');
  });

  it('says so when no one is signed in and no refresh token is held', async () => {
    held([], []);
    await render();

    expect(text()).toContain('No one is signed in to this client.');
    expect(text()).toContain('This client holds no active refresh token.');
  });

  it('revokes one refresh token only after its confirmation, then reloads', async () => {
    held([ADA_FAMILY, NAMELESS_FAMILY], []);
    revokeClientRefreshFamilyFn.mockResolvedValue({ ok: true, data: null });
    await render();

    await click(button('Revoke the refresh token of Ada Lovelace'));
    expect(revokeClientRefreshFamilyFn).not.toHaveBeenCalled();
    expect(text()).toContain('Revoke this refresh token?');

    held([NAMELESS_FAMILY], []);
    await click(button('Revoke token'));

    expect(revokeClientRefreshFamilyFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', familyId: 'family-1' },
    });
    expect(text()).not.toContain('Revoke this refresh token?');
    expect(text()).not.toContain('Ada Lovelace');
  });

  it('cancels a revocation with nothing revoked', async () => {
    held([ADA_FAMILY], []);
    await render();

    await click(button('Revoke the refresh token of Ada Lovelace'));
    await click(button('Cancel'));

    expect(revokeClientRefreshFamilyFn).not.toHaveBeenCalled();
    expect(text()).not.toContain('Revoke this refresh token?');
  });

  it('ends one session after its confirmation, which says the user stays signed in elsewhere', async () => {
    held([], [ADA_SESSION]);
    endClientSessionFn.mockResolvedValue({ ok: true, data: null });
    await render();

    await click(button('End the session of Ada Lovelace'));
    expect(text()).toContain('End this session?');
    expect(text()).toContain('They stay signed in to other apps');
    held([], []);
    await click(button('End session'));

    expect(endClientSessionFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', sessionId: 'session-1' },
    });
    expect(text()).toContain('No one is signed in to this client.');
  });

  it('says a session already gone ended meanwhile', async () => {
    held([], [ADA_SESSION]);
    endClientSessionFn.mockResolvedValue({
      ok: false,
      error: { code: 'NOT_FOUND', message: 'gone', status: 404 },
    });
    await render();

    await click(button('End the session of Ada Lovelace'));
    held([], []);
    await click(button('End session'));

    expect(text()).toContain('This is no longer active');
    // What ended meanwhile leaves the list too.
    expect(listClientSessionsFn).toHaveBeenCalledTimes(2);
    expect(text()).toContain('No one is signed in to this client.');
  });

  it('revokes all access only once the client ID is typed, then says what ended', async () => {
    held([ADA_FAMILY, NAMELESS_FAMILY], [ADA_SESSION]);
    revokeAllClientAccessFn.mockResolvedValue({
      ok: true,
      data: { revokedRefreshTokens: 2, endedSessions: 1 },
    });
    await render();

    await click(button('Revoke all access…'));
    expect(text()).toContain('Revoke all access to this client?');
    const confirm = button('Revoke all access');
    expect(confirm?.disabled).toBe(true);
    typeConfirmation('My App');
    expect(button('Revoke all access')?.disabled).toBe(true);
    typeConfirmation('app-123');
    expect(button('Revoke all access')?.disabled).toBe(false);

    held([], []);
    await click(button('Revoke all access'));

    expect(revokeAllClientAccessFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', confirm: 'app-123' },
    });
    expect(text()).toContain('Revoked 2 refresh tokens and ended 1 session.');
    expect(text()).toContain('No one is signed in to this client.');
    expect(text()).not.toContain('Revoke all access to this client?');
  });

  it('keeps the confirmation open and says why when the server refuses it', async () => {
    held([ADA_FAMILY], []);
    revokeAllClientAccessFn.mockResolvedValue({
      ok: false,
      error: { code: 'VALIDATION_ERROR', message: 'mismatch', status: 400 },
    });
    await render();

    await click(button('Revoke all access…'));
    typeConfirmation('app-123');
    await click(button('Revoke all access'));

    expect(text()).toContain('The confirmation did not match the client ID. Nothing was revoked.');
    expect(text()).toContain('Revoke all access to this client?');
  });

  it('reads the next page on request and adds it to the list', async () => {
    held([ADA_FAMILY], [], { families: 'cursor-2' });
    await render();

    listClientRefreshFamiliesFn.mockResolvedValue({
      ok: true,
      data: { items: [NAMELESS_FAMILY], nextCursor: null },
    });
    await click(button('Show more refresh tokens'));

    expect(listClientRefreshFamiliesFn).toHaveBeenLastCalledWith({
      data: { clientId: 'client-uuid', cursor: 'cursor-2' },
    });
    expect(text()).toContain('Ada Lovelace');
    expect(text()).toContain('Unnamed user');
    expect(button('Show more refresh tokens')).toBeUndefined();
  });

  it('keeps the rows it shows when a next page fails, and says why', async () => {
    held([ADA_FAMILY], [], { families: 'cursor-2' });
    await render();

    listClientRefreshFamiliesFn.mockResolvedValue({
      ok: false,
      error: { code: 'SERVER_ERROR', message: 'down', status: 502 },
    });
    await click(button('Show more refresh tokens'));

    expect(text()).toContain('Ada Lovelace');
    expect(document.querySelector('[role="alert"]')).not.toBeNull();
    expect(button('Show more refresh tokens')?.disabled).toBe(false);
  });

  it('drops a next page that answers after the list was read again', async () => {
    held([ADA_FAMILY], [], { families: 'cursor-2' });
    revokeClientRefreshFamilyFn.mockResolvedValue({ ok: true, data: null });
    await render();

    let answer: (value: unknown) => void = () => undefined;
    listClientRefreshFamiliesFn.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          answer = resolve;
        })
    );
    await click(button('Show more refresh tokens'));
    held([], []);
    await click(button('Revoke the refresh token of Ada Lovelace'));
    await click(button('Revoke token'));
    expect(text()).toContain('This client holds no active refresh token.');

    await act(async () => {
      answer({ ok: true, data: { items: [NAMELESS_FAMILY], nextCursor: null } });
    });
    await settle();

    expect(text()).not.toContain('Unnamed user');
    expect(text()).toContain('This client holds no active refresh token.');
  });

  it('hands an expired session to the page', async () => {
    listClientSessionsFn.mockResolvedValue({
      ok: false,
      error: { code: 'UNAUTHENTICATED', message: 'x', status: 401 },
    });
    listClientRefreshFamiliesFn.mockResolvedValue({
      ok: true,
      data: { items: [], nextCursor: null },
    });
    await render();

    expect(onUnauthenticated).toHaveBeenCalled();
  });
});

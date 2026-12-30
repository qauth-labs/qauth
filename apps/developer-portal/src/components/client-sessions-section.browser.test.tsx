import { beforeEach, describe, expect, it, type Mock, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type {
  ClientRefreshFamily,
  ClientSession,
  OAuthClient,
} from '../server/auth-server-client';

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

let onUnauthenticated: Mock<() => void>;

const ADA = {
  id: '0190a000-0000-7000-8000-000000000001',
  displayName: 'Ada Lovelace',
};
const NAMELESS = {
  id: '0190a000-0000-7000-8000-000000000002',
  displayName: null,
};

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
  vi.clearAllMocks();
  onUnauthenticated = vi.fn<() => void>();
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

/** One macrotask: nothing on the page marks the end of an answer that is dropped. */
const settle = () => new Promise((resolve) => setTimeout(resolve));

async function renderSection() {
  await render(
    <ClientSessionsSection
      client={CLIENT}
      onUnauthenticated={onUnauthenticated}
    />
  );
}

/** The page's whole text: dialogs render in a portal on `document.body`. */
const text = () => document.body.textContent ?? '';

const button = (name: string) => page.getByRole('button', { name });
const dialog = page.getByRole('alertdialog');
const inDialog = (name: string) => dialog.getByRole('button', { name });
const revokeAda = button('Revoke the refresh token of Ada Lovelace');
const endAda = button('End the session of Ada Lovelace');
const openRevokeAll = button('Revoke all access…');
const confirmRevokeAll = inDialog('Revoke all access');
const confirmation = dialog.getByRole('textbox');
const showMore = button('Show more refresh tokens');

describe('ClientSessionsSection (#625)', () => {
  it('lists sessions and refresh tokens by display name and opaque id, and never an address', async () => {
    held([ADA_FAMILY, NAMELESS_FAMILY], [ADA_SESSION]);
    await renderSection();

    await expect.element(endAda).toBeInTheDocument();
    await expect.element(revokeAda).toBeInTheDocument();
    expect(listClientSessionsFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid' },
    });
    expect(listClientRefreshFamiliesFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid' },
    });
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
    await renderSection();

    await expect.poll(text).toContain('No one is signed in to this client.');
    await expect
      .poll(text)
      .toContain('This client holds no active refresh token.');
  });

  it('revokes one refresh token only after its confirmation, then reloads', async () => {
    held([ADA_FAMILY, NAMELESS_FAMILY], []);
    revokeClientRefreshFamilyFn.mockResolvedValue({ ok: true, data: null });
    await renderSection();

    await userEvent.click(revokeAda);
    await expect.poll(text).toContain('Revoke this refresh token?');
    expect(revokeClientRefreshFamilyFn).not.toHaveBeenCalled();

    held([NAMELESS_FAMILY], []);
    await userEvent.click(inDialog('Revoke token'));

    await expect.element(dialog).not.toBeInTheDocument();
    await expect.poll(text).not.toContain('Ada Lovelace');
    expect(revokeClientRefreshFamilyFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', familyId: 'family-1' },
    });
    expect(text()).not.toContain('Revoke this refresh token?');
  });

  it('cancels a revocation with nothing revoked', async () => {
    held([ADA_FAMILY], []);
    await renderSection();

    await userEvent.click(revokeAda);
    await userEvent.click(inDialog('Cancel'));

    await expect.element(dialog).not.toBeInTheDocument();
    expect(revokeClientRefreshFamilyFn).not.toHaveBeenCalled();
    expect(text()).not.toContain('Revoke this refresh token?');
  });

  it('ends one session after its confirmation, which says the user stays signed in elsewhere', async () => {
    held([], [ADA_SESSION]);
    endClientSessionFn.mockResolvedValue({ ok: true, data: null });
    await renderSection();

    await userEvent.click(endAda);
    await expect.poll(text).toContain('End this session?');
    expect(text()).toContain('They stay signed in to other apps');
    held([], []);
    await userEvent.click(inDialog('End session'));

    await expect.poll(text).toContain('No one is signed in to this client.');
    expect(endClientSessionFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', sessionId: 'session-1' },
    });
  });

  it('says a session already gone ended meanwhile', async () => {
    held([], [ADA_SESSION]);
    endClientSessionFn.mockResolvedValue({
      ok: false,
      error: { code: 'NOT_FOUND', message: 'gone', status: 404 },
    });
    await renderSection();

    await userEvent.click(endAda);
    held([], []);
    await userEvent.click(inDialog('End session'));

    await expect.poll(text).toContain('This is no longer active');
    // What ended meanwhile leaves the list too.
    await vi.waitFor(() =>
      expect(listClientSessionsFn).toHaveBeenCalledTimes(2)
    );
    await expect.poll(text).toContain('No one is signed in to this client.');
  });

  it('revokes all access only once the client ID is typed, then says what ended', async () => {
    held([ADA_FAMILY, NAMELESS_FAMILY], [ADA_SESSION]);
    revokeAllClientAccessFn.mockResolvedValue({
      ok: true,
      data: { revokedRefreshTokens: 2, endedSessions: 1 },
    });
    await renderSection();

    await userEvent.click(openRevokeAll);
    await expect.poll(text).toContain('Revoke all access to this client?');
    await expect.element(confirmRevokeAll).toBeDisabled();
    await userEvent.fill(confirmation, 'My App');
    await expect.element(confirmation).toHaveValue('My App');
    await expect.element(confirmRevokeAll).toBeDisabled();
    await userEvent.fill(confirmation, 'app-123');
    await expect.element(confirmRevokeAll).toBeEnabled();

    held([], []);
    await userEvent.click(confirmRevokeAll);

    await expect.element(dialog).not.toBeInTheDocument();
    await expect.poll(text).toContain('No one is signed in to this client.');
    expect(revokeAllClientAccessFn).toHaveBeenCalledWith({
      data: { clientId: 'client-uuid', confirm: 'app-123' },
    });
    expect(text()).toContain('Revoked 2 refresh tokens and ended 1 session.');
    expect(text()).not.toContain('Revoke all access to this client?');
  });

  it('keeps the confirmation open and says why when the server refuses it', async () => {
    held([ADA_FAMILY], []);
    revokeAllClientAccessFn.mockResolvedValue({
      ok: false,
      error: { code: 'VALIDATION_ERROR', message: 'mismatch', status: 400 },
    });
    await renderSection();

    await userEvent.click(openRevokeAll);
    await userEvent.fill(confirmation, 'app-123');
    await userEvent.click(confirmRevokeAll);

    await expect
      .poll(text)
      .toContain(
        'The confirmation did not match the client ID. Nothing was revoked.'
      );
    expect(text()).toContain('Revoke all access to this client?');
  });

  it('reads the next page on request and adds it to the list', async () => {
    held([ADA_FAMILY], [], { families: 'cursor-2' });
    await renderSection();
    await expect.element(showMore).toBeInTheDocument();

    listClientRefreshFamiliesFn.mockResolvedValue({
      ok: true,
      data: { items: [NAMELESS_FAMILY], nextCursor: null },
    });
    await userEvent.click(showMore);

    await expect.poll(text).toContain('Unnamed user');
    expect(listClientRefreshFamiliesFn).toHaveBeenLastCalledWith({
      data: { clientId: 'client-uuid', cursor: 'cursor-2' },
    });
    expect(text()).toContain('Ada Lovelace');
    expect(showMore.query()).toBeNull();
  });

  it('keeps the rows it shows when a next page fails, and says why', async () => {
    held([ADA_FAMILY], [], { families: 'cursor-2' });
    await renderSection();
    await expect.element(showMore).toBeInTheDocument();

    listClientRefreshFamiliesFn.mockResolvedValue({
      ok: false,
      error: { code: 'SERVER_ERROR', message: 'down', status: 502 },
    });
    await userEvent.click(showMore);

    await expect.element(page.getByRole('alert')).toBeInTheDocument();
    expect(text()).toContain('Ada Lovelace');
    await expect.element(showMore).toBeEnabled();
  });

  it('drops a next page that answers after the list was read again', async () => {
    held([ADA_FAMILY], [], { families: 'cursor-2' });
    revokeClientRefreshFamilyFn.mockResolvedValue({ ok: true, data: null });
    await renderSection();
    await expect.element(showMore).toBeInTheDocument();

    let answer: (value: unknown) => void = () => undefined;
    listClientRefreshFamiliesFn.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          answer = resolve;
        })
    );
    await userEvent.click(showMore);
    held([], []);
    await userEvent.click(revokeAda);
    await userEvent.click(inDialog('Revoke token'));
    await expect
      .poll(text)
      .toContain('This client holds no active refresh token.');

    answer({ ok: true, data: { items: [NAMELESS_FAMILY], nextCursor: null } });
    // The first lets the answer be read, the second lets React render what it set.
    await settle();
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
    await renderSection();

    await vi.waitFor(() => expect(onUnauthenticated).toHaveBeenCalled());
  });
});

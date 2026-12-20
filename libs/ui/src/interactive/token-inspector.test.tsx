// @vitest-environment jsdom
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type TokenInspection, TokenInspector, type TokenInspectorAnswer } from './token-inspector';

/**
 * The token inspector (#607): a paste box and a result panel. The token is sent once and
 * forgotten; the panel shows what the realm says of it, never the token.
 */

const TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJhZGEifQ.c2lnbmF0dXJl';

const INSPECTION: TokenInspection = {
  tokenType: 'access_token',
  key: { kid: 'key-1', algorithm: 'ES384', purpose: 'token_signing', state: 'active' },
  subject: 'user-1',
  client_id: 'billing-app',
  audience: ['https://api.example.com'],
  scopes: ['openid', 'read'],
  jti: 'jti-1',
  sid: 'sid-1',
  issuedAt: '2026-12-20T10:00:00.000Z',
  expiresAt: '2026-12-20T10:15:00.000Z',
  expired: false,
  revocation: { token: false, session: false, key: false },
};

function setup(answer: TokenInspectorAnswer | (() => Promise<TokenInspectorAnswer>)) {
  const user = userEvent.setup();
  const inspect = vi.fn(typeof answer === 'function' ? answer : async () => answer);
  const view = render(
    <TokenInspector
      inspect={inspect}
      renderAuthorityTree={(inspection) => <p>{`Tree slot for ${inspection.jti}`}</p>}
    />
  );
  return { user, inspect, ...view };
}

async function pasteAndInspect(user: ReturnType<typeof userEvent.setup>) {
  await user.tab();
  expect(document.activeElement).toBe(screen.getByRole('textbox', { name: 'Token' }));
  await user.paste(TOKEN);
  await user.tab();
  await user.keyboard('{Enter}');
}

describe('TokenInspector', () => {
  it('is used with the keyboard alone, forgets the token, and shows and announces the details', async () => {
    const { user, inspect, container } = setup({ kind: 'inspected', inspection: INSPECTION });

    await pasteAndInspect(user);

    expect(inspect).toHaveBeenCalledWith(TOKEN);
    await waitFor(() =>
      expect(screen.getByRole('status').textContent).toBe(
        'The token was read. Nothing has ended this token.'
      )
    );
    expect((screen.getByRole('textbox', { name: 'Token' }) as HTMLTextAreaElement).value).toBe('');
    expect(screen.getByRole('heading', { name: 'Token details' })).toBeTruthy();
    expect(screen.getByText('Nothing has ended this token.')).toBeTruthy();
    expect(screen.getByText('billing-app')).toBeTruthy();
    expect(screen.getByText('key-1 (ES384)')).toBeTruthy();
    expect(screen.getByText('Tree slot for jti-1')).toBeTruthy();
    expect(container.innerHTML).not.toContain(TOKEN.split('.')[2]);
  });

  it('shows a revoked token, its ended session and its retired key', async () => {
    const { user } = setup({
      kind: 'inspected',
      inspection: {
        ...INSPECTION,
        key: { ...INSPECTION.key, state: 'retired' },
        revocation: { token: true, session: true, key: true },
      },
    });

    await pasteAndInspect(user);

    expect(await screen.findByText('This token no longer works.')).toBeTruthy();
    expect(
      screen.getByText(
        'It was revoked. Its session was revoked. The realm no longer verifies tokens with its signing key.'
      )
    ).toBeTruthy();
    expect(screen.getByText('Retired')).toBeTruthy();
  });

  it('says only that the realm did not issue a token of another realm', async () => {
    const { user, container } = setup({ kind: 'not-issued' });

    await pasteAndInspect(user);

    await waitFor(() =>
      expect(screen.getByRole('status').textContent).toBe('This realm did not issue this token.')
    );
    expect(screen.queryByRole('heading', { name: 'Token details' })).toBeNull();
    expect(container.innerHTML).not.toContain(TOKEN.split('.')[1]);
  });

  it('disables its button while an inspection runs, and announces a failure', async () => {
    let finish: (answer: TokenInspectorAnswer) => void = () => undefined;
    const { user } = setup(
      () =>
        new Promise<TokenInspectorAnswer>((resolve) => {
          finish = resolve;
        })
    );

    await pasteAndInspect(user);

    expect(screen.getByRole('button', { name: 'Inspect' }).hasAttribute('disabled')).toBe(true);
    expect(screen.getByRole('status').textContent).toBe('Inspecting…');
    finish({ kind: 'failed' });
    await waitFor(() =>
      expect(screen.getByRole('status').textContent).toBe(
        'The token could not be inspected. Try again.'
      )
    );
  });
});

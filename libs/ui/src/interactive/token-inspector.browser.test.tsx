import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import {
  type TokenInspection,
  TokenInspector,
  type TokenInspectorAnswer,
} from './token-inspector';

/**
 * The token inspector (#607): a paste box and a result panel. The token is sent once and
 * forgotten; the panel shows what the realm says of it, never the token.
 */

const TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJhZGEifQ.c2lnbmF0dXJl';

const INSPECTION: TokenInspection = {
  tokenType: 'access_token',
  key: {
    kid: 'key-1',
    algorithm: 'ES384',
    purpose: 'token_signing',
    state: 'active',
  },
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

const field = page.getByRole('textbox', { name: 'Token' });
const status = page.getByRole('status');
const resultHeading = page.getByRole('heading', { name: 'Token details' });

async function setup(
  answer: TokenInspectorAnswer | (() => Promise<TokenInspectorAnswer>)
) {
  const inspect = vi.fn(
    typeof answer === 'function' ? answer : async () => answer
  );
  const view = await render(
    <TokenInspector
      inspect={inspect}
      renderAuthorityTree={(inspection) => (
        <p>{`Tree slot for ${inspection.jti}`}</p>
      )}
    />
  );
  return { inspect, ...view };
}

/**
 * The token goes in whole, as a paste does; the test files run side by side and share one
 * clipboard, so none of them uses it.
 */
async function pasteAndInspect() {
  await userEvent.tab();
  await expect.element(field).toHaveFocus();
  await userEvent.fill(field, TOKEN);
  await expect.element(field).toHaveValue(TOKEN);
  await userEvent.tab();
  await userEvent.keyboard('{Enter}');
}

describe('TokenInspector', () => {
  it('is used with the keyboard alone, forgets the token, and shows and announces the details', async () => {
    const { inspect, container } = await setup({
      kind: 'inspected',
      inspection: INSPECTION,
    });

    await pasteAndInspect();

    await expect
      .element(status)
      .toHaveTextContent('The token was read. Nothing has ended this token.');
    expect(inspect).toHaveBeenCalledWith(TOKEN);
    await expect.element(field).toHaveValue('');
    await expect.element(resultHeading).toBeVisible();
    await expect
      .element(page.getByText('Nothing has ended this token.'))
      .toBeVisible();
    await expect.element(page.getByText('billing-app')).toBeVisible();
    await expect.element(page.getByText('key-1 (ES384)')).toBeVisible();
    await expect.element(page.getByText('Tree slot for jti-1')).toBeVisible();
    expect(container.innerHTML).not.toContain(TOKEN.split('.')[2]);
  });

  it('shows a revoked token, its ended session and its retired key', async () => {
    await setup({
      kind: 'inspected',
      inspection: {
        ...INSPECTION,
        key: { ...INSPECTION.key, state: 'retired' },
        revocation: { token: true, session: true, key: true },
      },
    });

    await pasteAndInspect();

    await expect
      .element(page.getByText('This token no longer works.'))
      .toBeVisible();
    await expect
      .element(
        page.getByText(
          'It was revoked. Its session was revoked. The realm no longer verifies tokens with its signing key.'
        )
      )
      .toBeVisible();
    await expect.element(page.getByText('Retired')).toBeVisible();
  });

  it('says only that the realm did not issue a token of another realm', async () => {
    const { container } = await setup({ kind: 'not-issued' });

    await pasteAndInspect();

    await expect
      .element(status)
      .toHaveTextContent('This realm did not issue this token.');
    await expect.element(resultHeading).not.toBeInTheDocument();
    expect(container.innerHTML).not.toContain(TOKEN.split('.')[1]);
  });

  it('disables its button while an inspection runs, and announces a failure', async () => {
    let finish: (answer: TokenInspectorAnswer) => void = () => undefined;
    await setup(
      () =>
        new Promise<TokenInspectorAnswer>((resolve) => {
          finish = resolve;
        })
    );

    await pasteAndInspect();

    await expect
      .element(page.getByRole('button', { name: 'Inspect' }))
      .toBeDisabled();
    await expect.element(status).toHaveTextContent('Inspecting…');
    finish({ kind: 'failed' });
    await expect
      .element(status)
      .toHaveTextContent('The token could not be inspected. Try again.');
  });
});

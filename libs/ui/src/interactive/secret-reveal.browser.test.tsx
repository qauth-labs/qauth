import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { SecretReveal } from './secret-reveal';

describe('SecretReveal', () => {
  it('shows the one-time secret with a "won\'t be shown again" warning', async () => {
    await render(
      <SecretReveal
        title="Client created"
        clientId="client-uuid"
        clientSecret={'a'.repeat(64)}
        onDone={vi.fn()}
      />
    );
    const dialog = page.getByRole('dialog', { name: 'Client created' });
    await expect.element(dialog).toMatchTextContent('client-uuid');
    await expect.element(dialog).toMatchTextContent('a'.repeat(64));
    const warning = page.getByRole('alert');
    await expect.element(warning).toMatchTextContent('not');
    await expect.element(warning).toMatchTextContent('shown again');
    await expect
      .element(page.getByRole('group', { name: 'Client secret' }))
      .toBeVisible();
  });

  it('omits the secret block for a public client (no secret)', async () => {
    await render(
      <SecretReveal
        title="Client created"
        clientId="client-uuid"
        onDone={vi.fn()}
      />
    );
    const dialog = page.getByRole('dialog');
    await expect.element(dialog).toMatchTextContent('client-uuid');
    await expect.element(dialog).toMatchTextContent('public client');
    await expect
      .element(page.getByRole('group', { name: 'Client ID' }))
      .toBeVisible();
    await expect
      .element(page.getByRole('group', { name: 'Client secret' }))
      .not.toBeInTheDocument();
    await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
  });

  it('cannot be dismissed with Escape; only the acknowledgement closes it', async () => {
    const onDone = vi.fn();
    await render(
      <SecretReveal
        title="Client created"
        clientId="c"
        clientSecret="s"
        onDone={onDone}
      />
    );
    await expect.element(page.getByRole('dialog')).toHaveFocus();
    await userEvent.keyboard('{Escape}');
    expect(onDone).not.toHaveBeenCalled();
    await userEvent.click(
      page.getByRole('button', { name: "I've stored the secret" })
    );
    expect(onDone).toHaveBeenCalledOnce();
  });

  it('takes the secret off the page before the browser keeps the page for Back', async () => {
    const onForget = vi.fn();
    const secret = 'b'.repeat(64);
    await render(
      <SecretReveal
        title="Client created"
        clientId="c"
        clientSecret={secret}
        onDone={vi.fn()}
        onForget={onForget}
      />
    );
    await expect
      .element(page.getByRole('group', { name: 'Client secret' }))
      .toBeVisible();

    // Read at once: nothing of the page runs after the event.
    window.dispatchEvent(new Event('pagehide'));

    expect(document.documentElement.outerHTML).not.toContain(secret);
    expect(onForget).toHaveBeenCalledOnce();
    await expect
      .element(page.getByRole('alert'))
      .toMatchTextContent('no longer shown');
    await expect
      .element(page.getByRole('button', { name: 'Close' }))
      .toBeVisible();
  });

  it('writes nothing on the server: it opens on a user action', () => {
    expect(
      renderToString(
        <SecretReveal
          title="T"
          clientId="c"
          clientSecret="s"
          onDone={vi.fn()}
        />
      )
    ).toBe('');
  });
});

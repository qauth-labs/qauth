// @vitest-environment jsdom
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

import { SecretReveal } from './secret-reveal';

describe('SecretReveal', () => {
  it('shows the one-time secret with a "won\'t be shown again" warning', () => {
    render(
      <SecretReveal
        title="Client created"
        clientId="client-uuid"
        clientSecret={'a'.repeat(64)}
        onDone={vi.fn()}
      />
    );
    const dialog = screen.getByRole('dialog', { name: 'Client created' });
    expect(dialog.textContent).toContain('client-uuid');
    expect(dialog.textContent).toContain('a'.repeat(64));
    const warning = screen.getByRole('alert');
    expect(warning.textContent).toContain('not');
    expect(warning.textContent).toContain('shown again');
    expect(screen.getByRole('group', { name: 'Client secret' })).toBeTruthy();
  });

  it('omits the secret block for a public client (no secret)', () => {
    render(<SecretReveal title="Client created" clientId="client-uuid" onDone={vi.fn()} />);
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('client-uuid');
    expect(dialog.textContent).toContain('public client');
    expect(screen.getByRole('group', { name: 'Client ID' })).toBeTruthy();
    expect(screen.queryByRole('group', { name: 'Client secret' })).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('cannot be dismissed with Escape; only the acknowledgement closes it', async () => {
    const user = userEvent.setup();
    const onDone = vi.fn();
    render(<SecretReveal title="Client created" clientId="c" clientSecret="s" onDone={onDone} />);
    await user.keyboard('{Escape}');
    expect(onDone).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: "I've stored the secret" }));
    expect(onDone).toHaveBeenCalledOnce();
  });

  it('writes nothing on the server: it opens on a user action', () => {
    expect(
      renderToString(<SecretReveal title="T" clientId="c" clientSecret="s" onDone={vi.fn()} />)
    ).toBe('');
  });
});

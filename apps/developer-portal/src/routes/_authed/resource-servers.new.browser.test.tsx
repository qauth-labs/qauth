import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

const { navigate } = vi.hoisted(() => ({ navigate: vi.fn() }));

vi.mock('../../server/actions/resource-servers', () => ({
  createResourceServerFn: vi.fn(),
}));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: vi.fn(() => ({ navigate })),
    Link: ({ children }: { children: React.ReactNode }) => (
      <span>{children}</span>
    ),
  };
});

import { createResourceServerFn } from '../../server/actions/resource-servers';
import { Route } from './resource-servers.new';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

beforeEach(() => vi.clearAllMocks());

/** The page's whole text. */
const text = () => document.body.textContent ?? '';

async function fillAndSubmit(scopes: string) {
  await userEvent.fill(
    page.getByRole('textbox', { name: 'Server URL' }),
    'https://mcp.example.com/notes'
  );
  await userEvent.fill(page.getByRole('textbox', { name: 'Name' }), 'Notes');
  await userEvent.fill(page.getByRole('textbox', { name: 'Scopes' }), scopes);
  await userEvent.click(page.getByRole('button', { name: 'Register' }));
}

describe('registering a resource server (#605)', () => {
  it('sends the form and opens the new server’s page', async () => {
    vi.mocked(createResourceServerFn).mockResolvedValue({
      ok: true,
      data: { id: 'rs-1' },
    } as never);
    await render(<PageComponent />);
    await fillAndSubmit(
      'notes:read Read your notes\nnotes:write Change your notes'
    );

    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith({
        to: '/resource-servers/$resourceServerId',
        params: { resourceServerId: 'rs-1' },
      })
    );
    expect(createResourceServerFn).toHaveBeenCalledWith({
      data: {
        resource: 'https://mcp.example.com/notes',
        name: 'Notes',
        scopes: [
          { scope: 'notes:read', text: { en: 'Read your notes' } },
          { scope: 'notes:write', text: { en: 'Change your notes' } },
        ],
      },
    });
  });

  it('shows what the form refuses without sending it', async () => {
    await render(<PageComponent />);
    await fillAndSubmit('notes:read');
    await expect.poll(text).toContain('Line 1: give the scope, a space');
    expect(createResourceServerFn).not.toHaveBeenCalled();
  });

  it('shows the realm’s refusal: a URL it already has', async () => {
    vi.mocked(createResourceServerFn).mockResolvedValue({
      ok: false,
      error: { code: 'CONFLICT', message: 'Conflict', status: 409 },
    });
    await render(<PageComponent />);
    await fillAndSubmit('notes:read Read your notes');
    await expect
      .poll(text)
      .toContain(
        'This realm already has a resource server at this URL, or a client that is issued tokens for it.'
      );
    expect(navigate).not.toHaveBeenCalled();
  });
});

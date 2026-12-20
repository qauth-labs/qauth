// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { navigate } = vi.hoisted(() => ({ navigate: vi.fn() }));

vi.mock('../../server/actions/resource-servers', () => ({
  createResourceServerFn: vi.fn(),
}));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: vi.fn(() => ({ navigate })),
    Link: ({ children }: { children: React.ReactNode }) => <span>{children}</span>,
  };
});

import { createResourceServerFn } from '../../server/actions/resource-servers';
import { Route } from './resource-servers.new';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const PageComponent = Route.options.component as NonNullable<typeof Route.options.component>;

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  vi.clearAllMocks();
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
});

function fill(name: string, value: string) {
  const field = container.querySelector(`[name="${name}"]`) as
    | HTMLInputElement
    | HTMLTextAreaElement;
  field.value = value;
}

async function submit() {
  await act(async () => {
    container
      .querySelector('form')
      ?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  });
}

describe('registering a resource server (#605)', () => {
  it('sends the form and opens the new server’s page', async () => {
    vi.mocked(createResourceServerFn).mockResolvedValue({
      ok: true,
      data: { id: 'rs-1' },
    } as never);
    act(() => root.render(<PageComponent />));
    fill('resource', 'https://mcp.example.com/notes');
    fill('name', 'Notes');
    fill('scopes', 'notes:read Read your notes\nnotes:write Change your notes');
    await submit();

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
    expect(navigate).toHaveBeenCalledWith({
      to: '/resource-servers/$resourceServerId',
      params: { resourceServerId: 'rs-1' },
    });
  });

  it('shows what the form refuses without sending it', async () => {
    act(() => root.render(<PageComponent />));
    fill('resource', 'https://mcp.example.com/notes');
    fill('name', 'Notes');
    fill('scopes', 'notes:read');
    await submit();
    expect(createResourceServerFn).not.toHaveBeenCalled();
    expect(container.textContent).toContain('Line 1: give the scope, a space');
  });

  it('shows the realm’s refusal: a URL it already has', async () => {
    vi.mocked(createResourceServerFn).mockResolvedValue({
      ok: false,
      error: { code: 'CONFLICT', message: 'Conflict', status: 409 },
    });
    act(() => root.render(<PageComponent />));
    fill('resource', 'https://mcp.example.com/notes');
    fill('name', 'Notes');
    fill('scopes', 'notes:read Read your notes');
    await submit();
    expect(container.textContent).toContain(
      'This realm already has a resource server at this URL, or a client that is issued tokens for it.'
    );
    expect(navigate).not.toHaveBeenCalled();
  });
});

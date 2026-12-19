// @vitest-environment jsdom
import { act, cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AddAppWizard, type CreateOutcome } from './add-app-wizard';
import { environmentsWithin } from './app-types';
import type { AppHost, ClientPlan } from './plan';

const PORTAL: AppHost = {
  environments: ['production'],
  setsDpop: false,
  setsAgent: false,
  setsKeys: false,
};

const CONSOLE: AppHost = {
  environments: environmentsWithin('development'),
  setsDpop: true,
  setsAgent: true,
  setsKeys: true,
};

const LINKS = {
  clients: '/clients',
  advanced: '/clients/new?advanced',
  client: (id: string) => `/clients/${id}`,
};

afterEach(cleanup);

/** Fills a field as a paste does: one input event, not one per key, so a test stays quick. */
async function fill(user: ReturnType<typeof userEvent.setup>, field: HTMLElement, text: string) {
  await user.click(field);
  await user.paste(text);
}

function created(clientSecret?: string): (plan: ClientPlan) => Promise<CreateOutcome> {
  return vi.fn(async (plan: ClientPlan) => ({
    ok: true as const,
    client: { id: 'c-1', clientId: 'app-1', name: plan.name, clientSecret },
  }));
}

describe('AddAppWizard', () => {
  it('asks what is being built first, with six answers and a way to the full form', () => {
    render(<AddAppWizard host={PORTAL} create={created()} links={LINKS} />);
    expect(screen.getByRole('heading', { name: 'What are you building?' })).toBeTruthy();
    const group = screen.getByRole('group', { name: /Pick the kind of app/ });
    expect(
      within(group)
        .getAllByRole('radio')
        .map((radio) => radio.getAttribute('value'))
    ).toEqual(['web', 'spa', 'native', 'mcp-server', 'agent', 'machine']);
    expect(screen.getByRole('link', { name: 'Use the full form' }).getAttribute('href')).toBe(
      '/clients/new?advanced'
    );
    expect(
      screen.getByRole('list', { name: 'Steps' }).querySelector('[aria-current="step"]')
        ?.textContent
    ).toContain('What you are building');
  });

  it('says so when Continue is pressed with no answer', async () => {
    const user = userEvent.setup();
    render(<AddAppWizard host={PORTAL} create={created()} links={LINKS} />);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(screen.getByRole('alert').textContent).toBe('Pick what you are building to continue.');
    expect(
      screen.getByRole('group', { name: /Pick the kind of app/ }).getAttribute('aria-invalid')
    ).toBe('true');
  });

  it('creates a single-page app by keyboard alone, and ends on its snippet', async () => {
    const user = userEvent.setup();
    const create = created('never-shown');
    render(<AddAppWizard host={PORTAL} create={create} links={LINKS} />);

    // Step 1: Tab to the answers, arrow to the second, Enter submits the form.
    await user.tab();
    expect(document.activeElement?.getAttribute('value')).toBe('web');
    await user.keyboard('{ArrowDown}');
    expect(document.activeElement?.getAttribute('value')).toBe('spa');
    await user.keyboard('{Enter}');

    // Step 2: the heading takes the focus; the BFF note leads.
    const details = screen.getByRole('heading', { name: 'Tell us about your app' });
    expect(document.activeElement).toBe(details);
    expect(screen.getByText('Consider a backend for frontend')).toBeTruthy();
    expect(screen.queryByRole('radio')).toBeNull();
    await user.tab();
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('textbox', { name: 'Name' }));
    await user.keyboard('Notes');
    await user.tab();
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('textbox', { name: 'Redirect URIs' }));
    await user.keyboard('https://notes.example.com/callback');
    // Enter in the one-line Scopes field submits the step.
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('textbox', { name: 'Scopes' }));
    await user.keyboard('{Enter}');

    // Step 3: review, then create.
    expect(document.activeElement).toBe(
      screen.getByRole('heading', { name: 'Review your client' })
    );
    expect(screen.getByText('Public: it holds no secret')).toBeTruthy();
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Back' }));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Create client' }));
    await user.keyboard('{Enter}');
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'spa',
        name: 'Notes',
        redirectUris: ['https://notes.example.com/callback'],
        tokenEndpointAuthMethod: 'none',
        grantTypes: ['authorization_code', 'refresh_token'],
        requirePkce: true,
      })
    );

    // Step 4: the client, no secret for a public client, and the snippet to copy.
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: 'Notes is ready' }));
    expect(screen.queryByText('never-shown')).toBeNull();
    const code = screen.getByRole('group', { name: 'Example code' });
    expect(code.textContent).toContain("clientId: 'app-1',");
    expect(code.textContent).toContain("codeChallengeMethod: 'S256'");
    expect(screen.getByRole('link', { name: 'Open Notes' }).getAttribute('href')).toBe(
      '/clients/c-1'
    );
  });

  it('refuses a loopback redirect URI of a production web app and focuses the field', async () => {
    const user = userEvent.setup();
    render(<AddAppWizard host={PORTAL} create={created()} links={LINKS} initialType="web" />);
    await fill(user, screen.getByRole('textbox', { name: 'Name' }), 'Notes');
    await fill(
      user,
      screen.getByRole('textbox', { name: 'Redirect URIs' }),
      'http://localhost:3000/callback'
    );
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    const field = screen.getByRole('textbox', { name: 'Redirect URIs' });
    expect(field.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(field);
    const describedBy = field.getAttribute('aria-describedby')?.split(' ') ?? [];
    expect(describedBy.map((id) => document.getElementById(id)?.textContent)).toContain(
      'http://localhost:3000/callback is a loopback URL, which only a development client may use. Use an https URL.'
    );
  });

  it('shows the secret of a web app once, and never one of an agent', async () => {
    const user = userEvent.setup();
    render(
      <AddAppWizard host={PORTAL} create={created('s3cret')} links={LINKS} initialType="web" />
    );
    await fill(user, screen.getByRole('textbox', { name: 'Name' }), 'Notes');
    await fill(
      user,
      screen.getByRole('textbox', { name: 'Redirect URIs' }),
      'https://notes.example.com/callback'
    );
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.click(screen.getByRole('button', { name: 'Create client' }));
    expect(screen.getByRole('group', { name: 'Client secret' }).textContent).toContain('s3cret');
    // The page is left ("Open Notes", signing out): the secret goes before the browser keeps it.
    act(() => {
      window.dispatchEvent(new Event('pagehide'));
    });
    expect(screen.queryByText('s3cret')).toBeNull();
    expect(screen.getByText(/The secret is no longer shown/)).toBeTruthy();
    cleanup();

    render(
      <AddAppWizard host={PORTAL} create={created('s3cret')} links={LINKS} initialType="agent" />
    );
    expect(screen.queryByRole('radio')).toBeNull();
    expect(screen.getByText(/An agent never authenticates with a secret/)).toBeTruthy();
    await fill(user, screen.getByRole('textbox', { name: 'Name' }), 'Notes agent');
    await fill(
      user,
      screen.getByRole('textbox', { name: 'Redirect URIs' }),
      'https://agent.example.com/callback'
    );
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(screen.getByText("Your realm's admin sets these, not this page:")).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Create client' }));
    expect(screen.queryByText('s3cret')).toBeNull();
    expect(screen.queryByRole('group', { name: 'Client secret' })).toBeNull();
    expect(screen.getByText(/authenticates with a signed key/)).toBeTruthy();
  });

  it('offers the admin console its environments, DPoP and a key set URL', async () => {
    const user = userEvent.setup();
    const create = created();
    render(<AddAppWizard host={CONSOLE} create={create} links={LINKS} initialType="agent" />);
    const environments = screen.getByRole('group', { name: 'Environment' });
    expect(
      within(environments)
        .getAllByRole('radio')
        .map((radio) => radio.getAttribute('value'))
    ).toEqual(['development', 'staging', 'production']);
    expect(
      (within(environments).getByRole('radio', { name: /^Production/ }) as HTMLInputElement).checked
    ).toBe(true);
    expect(
      (screen.getByRole('checkbox', { name: /Bind its tokens to a key/ }) as HTMLInputElement)
        .checked
    ).toBe(true);
    await fill(user, screen.getByRole('textbox', { name: 'Name' }), 'Notes agent');
    await fill(
      user,
      screen.getByRole('textbox', { name: 'Redirect URIs' }),
      'https://agent.example.com/callback'
    );
    await fill(
      user,
      screen.getByRole('textbox', { name: 'Key set URL (JWKS)' }),
      'https://agent.example.com/jwks.json'
    );
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.click(screen.getByRole('button', { name: 'Create client' }));
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({
        isAgent: true,
        dpopBoundAccessTokens: true,
        jwksUri: 'https://agent.example.com/jwks.json',
        environment: 'production',
        forTheAdmin: [],
      })
    );
  });

  it('hands an MCP server on to the resource server registration', async () => {
    const user = userEvent.setup();
    const create = created();
    render(<AddAppWizard host={PORTAL} create={create} links={LINKS} />);
    await user.click(screen.getByRole('radio', { name: /An MCP server/ }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(
      screen.getByRole('heading', { name: 'Register your MCP server as a resource server' })
    ).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Read the MCP quickstart' }).getAttribute('href')).toBe(
      'https://docs.qauth.dev/integrate/mcp-quickstart/'
    );
    expect(screen.getByRole('group', { name: '@qauth-labs/resource-guard code' })).toBeTruthy();
    expect(create).not.toHaveBeenCalled();
  });

  it('keeps the details when the review goes back, and shows why a create was refused', async () => {
    const user = userEvent.setup();
    const create = vi.fn(async () => ({
      ok: false as const,
      message: 'Scope notes:read is not allowed.',
    }));
    render(<AddAppWizard host={PORTAL} create={create} links={LINKS} initialType="machine" />);
    expect(screen.queryByRole('textbox', { name: 'Redirect URIs' })).toBeNull();
    await fill(user, screen.getByRole('textbox', { name: 'Name' }), 'Export');
    await fill(user, screen.getByRole('textbox', { name: 'Scopes' }), 'notes:read');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.click(screen.getByRole('button', { name: 'Create client' }));
    expect(screen.getByText('Scope notes:read is not allowed.')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect((screen.getByRole('textbox', { name: 'Name' }) as HTMLInputElement).value).toBe(
      'Export'
    );
  });

  it('says so when the create never reached the server, and lets the developer try again', async () => {
    const user = userEvent.setup();
    const create = vi
      .fn<(plan: ClientPlan) => Promise<CreateOutcome>>()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockImplementationOnce(created());
    render(<AddAppWizard host={PORTAL} create={create} links={LINKS} initialType="machine" />);
    await fill(user, screen.getByRole('textbox', { name: 'Name' }), 'Export');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    // A machine client with no scope could never get a token: the details step says so.
    expect(screen.getByText(/Enter at least one scope/)).toBeTruthy();
    expect(create).not.toHaveBeenCalled();
    await fill(user, screen.getByRole('textbox', { name: 'Scopes' }), 'notes:read');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.click(screen.getByRole('button', { name: 'Create client' }));
    expect(screen.getByRole('alert').textContent).toContain('The server could not be reached.');
    const again = screen.getByRole('button', { name: 'Create client' }) as HTMLButtonElement;
    expect(again.disabled).toBe(false);
    await user.click(again);
    expect(screen.getByRole('heading', { name: 'Export is ready' })).toBeTruthy();
  });

  it('renders on the server with no script, at its first step or at an answer’s details', () => {
    expect(
      renderToString(<AddAppWizard host={PORTAL} create={created()} links={LINKS} />)
    ).toContain('What are you building?');
    expect(
      renderToString(
        <AddAppWizard host={PORTAL} create={created()} links={LINKS} initialType="native" />
      )
    ).toContain('com.example.app:/callback');
  });
});

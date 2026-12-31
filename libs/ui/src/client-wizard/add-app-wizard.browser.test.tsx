import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { type Locator, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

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

function created(
  clientSecret?: string
): (plan: ClientPlan) => Promise<CreateOutcome> {
  return vi.fn(async (plan: ClientPlan) => ({
    ok: true as const,
    client: { id: 'c-1', clientId: 'app-1', name: plan.name, clientSecret },
  }));
}

const textbox = (name: string) => page.getByRole('textbox', { name });
const button = (name: string) => page.getByRole('button', { name });
const heading = (name: string) => page.getByRole('heading', { name });
const kinds = page.getByRole('group', { name: /Pick the kind of app/ });

/** The values of a group's radio buttons, in order. */
const answers = (group: Locator) =>
  group
    .getByRole('radio')
    .elements()
    .map((radio) => radio.getAttribute('value'));

describe('AddAppWizard', () => {
  it('asks what is being built first, with six answers and a way to the full form', async () => {
    await render(
      <AddAppWizard host={PORTAL} create={created()} links={LINKS} />
    );
    await expect.element(heading('What are you building?')).toBeVisible();
    expect(answers(kinds)).toEqual([
      'web',
      'spa',
      'native',
      'mcp-server',
      'agent',
      'machine',
    ]);
    await expect
      .element(page.getByRole('link', { name: 'Use the full form' }))
      .toHaveAttribute('href', '/clients/new?advanced');
    expect(
      page
        .getByRole('list', { name: 'Steps' })
        .element()
        .querySelector('[aria-current="step"]')?.textContent
    ).toContain('What you are building');
  });

  it('says so when Continue is pressed with no answer', async () => {
    await render(
      <AddAppWizard host={PORTAL} create={created()} links={LINKS} />
    );
    await userEvent.click(button('Continue'));
    await expect
      .element(page.getByRole('alert'))
      .toHaveTextContent('Pick what you are building to continue.');
    await expect.element(kinds).toHaveAttribute('aria-invalid', 'true');
  });

  it('creates a single-page app by keyboard alone, and ends on its snippet', async () => {
    const create = created('never-shown');
    await render(<AddAppWizard host={PORTAL} create={create} links={LINKS} />);

    // Step 1: Tab to the answers, arrow to the second, Enter submits the form.
    await userEvent.tab();
    await expect
      .poll(() => document.activeElement?.getAttribute('value'))
      .toBe('web');
    await userEvent.keyboard('{ArrowDown}');
    await expect
      .poll(() => document.activeElement?.getAttribute('value'))
      .toBe('spa');
    await userEvent.keyboard('{Enter}');

    // Step 2: the heading takes the focus; the BFF note leads.
    await expect.element(heading('Tell us about your app')).toHaveFocus();
    await expect
      .element(page.getByText('Consider a backend for frontend'))
      .toBeVisible();
    await expect.element(page.getByRole('radio')).not.toBeInTheDocument();
    await userEvent.tab();
    await userEvent.tab();
    await expect.element(textbox('Name')).toHaveFocus();
    await userEvent.keyboard('Notes');
    await userEvent.tab();
    await userEvent.tab();
    await expect.element(textbox('Redirect URIs')).toHaveFocus();
    await userEvent.keyboard('https://notes.example.com/callback');
    // Enter in the one-line Scopes field submits the step.
    await userEvent.tab();
    await expect.element(textbox('Scopes')).toHaveFocus();
    await userEvent.keyboard('{Enter}');

    // Step 3: review, then create.
    await expect.element(heading('Review your client')).toHaveFocus();
    await expect
      .element(page.getByText('Public: it holds no secret'))
      .toBeVisible();
    await userEvent.tab();
    await expect.element(button('Back')).toHaveFocus();
    await userEvent.tab();
    await expect.element(button('Create client')).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    // Step 4: the client, no secret for a public client, and the snippet to copy.
    await expect.element(heading('Notes is ready')).toHaveFocus();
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

    await expect.element(page.getByText('never-shown')).not.toBeInTheDocument();
    const code = page.getByRole('group', { name: 'Example code' });
    await expect.element(code).toMatchTextContent("clientId: 'app-1',");
    await expect
      .element(code)
      .toMatchTextContent("codeChallengeMethod: 'S256'");
    await expect
      .element(page.getByRole('link', { name: 'Open Notes' }))
      .toHaveAttribute('href', '/clients/c-1');
  });

  it('refuses a loopback redirect URI of a production web app and focuses the field', async () => {
    await render(
      <AddAppWizard
        host={PORTAL}
        create={created()}
        links={LINKS}
        initialType="web"
      />
    );
    await userEvent.fill(textbox('Name'), 'Notes');
    await userEvent.fill(
      textbox('Redirect URIs'),
      'http://localhost:3000/callback'
    );
    await userEvent.click(button('Continue'));
    const locator = textbox('Redirect URIs');
    await expect.element(locator).toHaveAttribute('aria-invalid', 'true');
    await expect.element(locator).toHaveFocus();
    const field = locator.element();
    const describedBy =
      field.getAttribute('aria-describedby')?.split(' ') ?? [];
    expect(
      describedBy.map((id) => document.getElementById(id)?.textContent)
    ).toContain(
      'http://localhost:3000/callback is a loopback URL, which only a development client may use. Use an https URL.'
    );
  });

  it('shows the secret of a web app once, and never one of an agent', async () => {
    const web = await render(
      <AddAppWizard
        host={PORTAL}
        create={created('s3cret')}
        links={LINKS}
        initialType="web"
      />
    );
    await userEvent.fill(textbox('Name'), 'Notes');
    await userEvent.fill(
      textbox('Redirect URIs'),
      'https://notes.example.com/callback'
    );
    await userEvent.click(button('Continue'));
    await userEvent.click(button('Create client'));
    await expect
      .element(page.getByRole('group', { name: 'Client secret' }))
      .toMatchTextContent('s3cret');
    // The page is left ("Open Notes", signing out): the secret goes before the browser keeps it.
    window.dispatchEvent(new Event('pagehide'));
    // Read at once: the secret is off the page before the event's handlers return.
    expect(page.getByText('s3cret').query()).toBeNull();
    await expect
      .element(page.getByText(/The secret is no longer shown/))
      .toBeVisible();
    await web.unmount();

    await render(
      <AddAppWizard
        host={PORTAL}
        create={created('s3cret')}
        links={LINKS}
        initialType="agent"
      />
    );
    await expect
      .element(page.getByText(/An agent never authenticates with a secret/))
      .toBeVisible();
    await expect.element(page.getByRole('radio')).not.toBeInTheDocument();
    await userEvent.fill(textbox('Name'), 'Notes agent');
    await userEvent.fill(
      textbox('Redirect URIs'),
      'https://agent.example.com/callback'
    );
    await userEvent.click(button('Continue'));
    await expect
      .element(page.getByText("Your realm's admin sets these, not this page:"))
      .toBeVisible();
    await userEvent.click(button('Create client'));
    await expect
      .element(page.getByText(/authenticates with a signed key/))
      .toBeVisible();
    await expect.element(page.getByText('s3cret')).not.toBeInTheDocument();
    await expect
      .element(page.getByRole('group', { name: 'Client secret' }))
      .not.toBeInTheDocument();
  });

  it('offers the admin console its environments, DPoP and a key set URL', async () => {
    const create = created();
    await render(
      <AddAppWizard
        host={CONSOLE}
        create={create}
        links={LINKS}
        initialType="agent"
      />
    );
    const environments = page.getByRole('group', { name: 'Environment' });
    await expect.element(environments).toBeVisible();
    expect(answers(environments)).toEqual([
      'development',
      'staging',
      'production',
    ]);
    await expect
      .element(environments.getByRole('radio', { name: /^Production/ }))
      .toBeChecked();
    await expect
      .element(page.getByRole('checkbox', { name: /Bind its tokens to a key/ }))
      .toBeChecked();
    await userEvent.fill(textbox('Name'), 'Notes agent');
    await userEvent.fill(
      textbox('Redirect URIs'),
      'https://agent.example.com/callback'
    );
    await userEvent.fill(
      textbox('Key set URL (JWKS)'),
      'https://agent.example.com/jwks.json'
    );
    await userEvent.click(button('Continue'));
    await userEvent.click(button('Create client'));
    await expect.element(heading('Notes agent is ready')).toBeVisible();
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
    const create = created();
    await render(<AddAppWizard host={PORTAL} create={create} links={LINKS} />);
    await userEvent.click(page.getByRole('radio', { name: /An MCP server/ }));
    await userEvent.click(button('Continue'));
    await expect
      .element(heading('Register your MCP server as a resource server'))
      .toBeVisible();
    await expect
      .element(page.getByRole('link', { name: 'Read the MCP quickstart' }))
      .toHaveAttribute(
        'href',
        'https://docs.qauth.dev/integrate/mcp-quickstart/'
      );
    await expect
      .element(
        page.getByRole('group', { name: '@qauth-labs/resource-guard code' })
      )
      .toBeVisible();
    expect(create).not.toHaveBeenCalled();
  });

  it('keeps the details when the review goes back, and shows why a create was refused', async () => {
    const create = vi.fn(async () => ({
      ok: false as const,
      message: 'Scope notes:read is not allowed.',
    }));
    await render(
      <AddAppWizard
        host={PORTAL}
        create={create}
        links={LINKS}
        initialType="machine"
      />
    );
    await expect.element(textbox('Name')).toBeVisible();
    await expect.element(textbox('Redirect URIs')).not.toBeInTheDocument();
    await userEvent.fill(textbox('Name'), 'Export');
    await userEvent.fill(textbox('Scopes'), 'notes:read');
    await userEvent.click(button('Continue'));
    await userEvent.click(button('Create client'));
    await expect
      .element(page.getByText('Scope notes:read is not allowed.'))
      .toBeVisible();
    await userEvent.click(button('Back'));
    await expect.element(textbox('Name')).toHaveValue('Export');
  });

  it('asks a machine client for a scope: it could never get a token without one', async () => {
    const create = created();
    await render(
      <AddAppWizard
        host={PORTAL}
        create={create}
        links={LINKS}
        initialType="machine"
      />
    );
    await userEvent.fill(textbox('Name'), 'Export');
    await userEvent.click(button('Continue'));
    await expect
      .element(page.getByText(/Enter at least one scope/))
      .toBeVisible();
    expect(create).not.toHaveBeenCalled();
  });

  it.each([
    {
      what: 'the create gave no answer',
      create: async () => {
        throw new TypeError('Failed to fetch');
      },
      why: 'No answer came back, so the client may have been created or not.',
    },
    {
      what: 'the surface says why nobody can tell',
      create: async () => ({
        ok: false as const,
        mayExist: true as const,
        message: 'Its answer could not be read.',
      }),
      why: 'Its answer could not be read.',
    },
  ])(
    'says that the client may exist when $what, and leads to the client list alone',
    async ({ create, why }) => {
      await render(
        <AddAppWizard
          host={PORTAL}
          create={create}
          links={LINKS}
          initialType="machine"
        />
      );
      await userEvent.fill(textbox('Name'), 'Export');
      await userEvent.fill(textbox('Scopes'), 'notes:read');
      await userEvent.click(button('Continue'));
      await userEvent.click(button('Create client'));
      const alert = page.getByRole('alert');
      await expect
        .element(alert)
        .toMatchTextContent('The client may already exist');
      await expect.element(alert).toMatchTextContent(why);
      await expect
        .element(page.getByText('The client was not created'))
        .not.toBeInTheDocument();
      // The button that had the focus is gone, and nothing on the step creates the client again.
      await expect.element(heading('Review your client')).toHaveFocus();
      expect(page.getByRole('button').elements()).toEqual([]);
      await expect
        .element(page.getByRole('link', { name: 'Go to the client list' }))
        .toHaveAttribute('href', '/clients');
    }
  );

  it('renders on the server with no script, at its first step or at an answer’s details', () => {
    expect(
      renderToString(
        <AddAppWizard host={PORTAL} create={created()} links={LINKS} />
      )
    ).toContain('What are you building?');
    expect(
      renderToString(
        <AddAppWizard
          host={PORTAL}
          create={created()}
          links={LINKS}
          initialType="native"
        />
      )
    ).toContain('com.example.app:/callback');
  });
});

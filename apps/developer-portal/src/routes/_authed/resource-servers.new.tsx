import { Alert, Button, FormField, Input } from '@qauth-labs/ui';
import { createFileRoute, Link, useRouter } from '@tanstack/react-router';
import { type FormEvent, useState } from 'react';

import { resourceServerErrorMessage } from '../../components/resource-server-error';
import {
  RESOURCE_MAX_LENGTH,
  RESOURCE_SERVER_NAME_MAX_LENGTH,
  ResourceServerInputError,
  resourceServerInputOf,
} from '../../components/resource-server-form';
import { createResourceServerFn } from '../../server/actions/resource-servers';

export const Route = createFileRoute('/_authed/resource-servers/new')({
  component: NewResourceServerPage,
});

const TEXTAREA_CLASS =
  'rounded-control border-input bg-card focus-visible:border-ring flex w-full border px-3 py-2 font-mono text-base disabled:opacity-50 md:text-sm';

/**
 * Register a resource server (#605): its URL (the resource indicator its
 * tokens name), a name, and the scopes it defines, each with what a user is
 * asked to allow. The add-app wizard's MCP server answer leads here.
 */
function NewResourceServerPage() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    let input;
    try {
      input = resourceServerInputOf({
        resource: form.get('resource'),
        name: form.get('name'),
        scopeLines: form.get('scopes'),
      });
    } catch (refusal) {
      if (!(refusal instanceof ResourceServerInputError)) throw refusal;
      setError(refusal.message);
      return;
    }
    setBusy(true);
    setError(undefined);
    const result = await createResourceServerFn({ data: input });
    setBusy(false);
    if (result.ok) {
      await router.navigate({
        to: '/resource-servers/$resourceServerId',
        params: { resourceServerId: result.data.id },
      });
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
      return;
    }
    setError(resourceServerErrorMessage(result.error));
  }

  return (
    <main className="mx-auto max-w-2xl px-6 py-10">
      <div className="mb-6">
        <Link
          to="/resource-servers"
          className="text-primary-text text-sm underline-offset-4 hover:underline"
        >
          ← Back to resource servers
        </Link>
      </div>
      <h1 className="text-foreground mb-2 text-3xl leading-tight">
        Register a resource server
      </h1>
      <p className="text-body mb-8 text-sm">
        An MCP server, or any API that accepts this realm’s access tokens, is
        registered by its URL. Agents and apps ask for a token for that URL,
        with the scopes it defines. An administrator of this realm may have to
        approve it first.
      </p>

      <form
        onSubmit={(event) => void submit(event)}
        className="flex flex-col gap-6"
        aria-label="Register a resource server"
        noValidate
      >
        <FormField
          label="Server URL"
          htmlFor="resource"
          helperText="The https URL your server answers at, such as https://mcp.example.com/mcp. Its tokens name it as their audience."
        >
          <Input
            id="resource"
            name="resource"
            type="text"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            required
            maxLength={RESOURCE_MAX_LENGTH}
            disabled={busy}
          />
        </FormField>
        <FormField
          label="Name"
          htmlFor="name"
          helperText="What the realm’s administrators and users see, such as Notes MCP server."
        >
          <Input
            id="name"
            name="name"
            type="text"
            autoComplete="off"
            required
            maxLength={RESOURCE_SERVER_NAME_MAX_LENGTH}
            disabled={busy}
          />
        </FormField>
        <FormField
          label="Scopes"
          htmlFor="scopes"
          helperText="One a line: the scope, a space, then what a user is asked to allow. For example: notes:read Read your notes"
        >
          <textarea
            id="scopes"
            name="scopes"
            rows={4}
            required
            spellCheck={false}
            disabled={busy}
            className={TEXTAREA_CLASS}
          />
        </FormField>

        {error === undefined ? null : (
          <Alert
            variant="error"
            title="The resource server was not registered."
          >
            <p>{error}</p>
          </Alert>
        )}

        <div className="flex flex-wrap gap-3">
          <Button type="submit" disabled={busy}>
            {busy ? 'Registering…' : 'Register'}
          </Button>
          <Link to="/resource-servers">
            <Button type="button" variant="outline" disabled={busy}>
              Cancel
            </Button>
          </Link>
        </div>
      </form>
    </main>
  );
}

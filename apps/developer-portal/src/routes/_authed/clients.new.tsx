import { Card, CardContent, CardHeader, CardTitle } from '@qauth-labs/ui';
import {
  AddAppWizard,
  type ClientPlan,
  type CreateOutcome,
  isAppType,
} from '@qauth-labs/ui/client-wizard';
import { SecretReveal } from '@qauth-labs/ui/interactive';
import { createFileRoute, Link, useRouter } from '@tanstack/react-router';
import { useState } from 'react';

import {
  createdClientOf,
  createInputOf,
  type NewClientSearch,
  PORTAL_HOST,
  PORTAL_WIZARD_LINKS,
} from '../../components/add-app';
import { clientErrorMessage } from '../../components/client-error';
import {
  ClientForm,
  type ClientFormValues,
} from '../../components/client-form';
import { createClientFn } from '../../server/actions/clients';
import { portalIssuerFn } from '../../server/actions/portal-issuer';
import type { ClientWithSecret } from '../../server/auth-server-client';

/**
 * Reads `/clients/new`'s query: `?type=<answer>` opens the wizard at that
 * answer's details, `?form=advanced` the full form. Anything else is dropped,
 * so a link with a stray value still opens the wizard's first step.
 */
function newClientSearch(raw: Record<string, unknown>): NewClientSearch {
  if (raw['form'] === 'advanced') return { form: 'advanced' };
  return isAppType(raw['type']) ? { type: raw['type'] } : {};
}

export const Route = createFileRoute('/_authed/clients/new')({
  validateSearch: newClientSearch,
  // The realm's issuer, for the snippets of the wizard's last step.
  loader: () => portalIssuerFn(),
  component: NewClientPage,
});

/**
 * A new client: the type-first wizard (#603), or with `?form=advanced` the
 * full form, for a developer who knows what they want.
 */
function NewClientPage() {
  const search = Route.useSearch();
  return (
    <main className="mx-auto max-w-2xl px-6 py-10">
      <div className="mb-6">
        <Link
          to="/clients"
          className="text-primary-text text-sm underline-offset-4 hover:underline"
        >
          ← Back to clients
        </Link>
      </div>
      {search.form === 'advanced' ? (
        <AdvancedForm />
      ) : (
        <Wizard search={search} />
      )}
    </main>
  );
}

function Wizard({ search }: { search: NewClientSearch }) {
  const router = useRouter();
  const { issuer } = Route.useLoaderData();

  async function create(plan: ClientPlan): Promise<CreateOutcome> {
    const result = await createClientFn({ data: createInputOf(plan) });
    if (result.ok) return { ok: true, client: createdClientOf(result.data) };
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
    }
    return { ok: false, message: clientErrorMessage(result.error) };
  }

  return (
    <>
      <h1 className="text-foreground mb-6 text-3xl leading-tight">
        Add an app
      </h1>
      <AddAppWizard
        host={PORTAL_HOST}
        create={create}
        links={PORTAL_WIZARD_LINKS}
        initialType={search.type}
        {...(issuer === null ? {} : { issuer })}
      />
    </>
  );
}

function AdvancedForm() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  // Holds the one-time secret response. Cleared (and never persisted) once the
  // developer acknowledges the secret display.
  const [created, setCreated] = useState<ClientWithSecret | null>(null);

  async function handleSubmit(values: ClientFormValues) {
    setBusy(true);
    setError(undefined);
    const result = await createClientFn({
      data: {
        name: values.name,
        description: values.description || null,
        redirectUris: values.redirectUris,
        scopes: values.scopes,
        grantTypes: values.grantTypes,
        tokenEndpointAuthMethod: values.tokenEndpointAuthMethod,
      },
    });
    setBusy(false);

    if (result.ok) {
      setCreated(result.data);
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
      return;
    }
    setError(clientErrorMessage(result.error));
  }

  async function finishReveal() {
    const id = created?.id;
    setCreated(null);
    if (id) {
      await router.navigate({
        to: '/clients/$clientId',
        params: { clientId: id },
      });
    } else {
      await router.navigate({ to: '/clients' });
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>New OAuth client</CardTitle>
        </CardHeader>
        <CardContent>
          <ClientForm
            submitLabel="Create client"
            busy={busy}
            error={error}
            onSubmit={(v) => void handleSubmit(v)}
            onCancel={() => void router.navigate({ to: '/clients' })}
          />
        </CardContent>
      </Card>

      {created ? (
        <SecretReveal
          title="Client created"
          clientId={created.clientId}
          clientSecret={created.clientSecret}
          onForget={() => setCreated({ ...created, clientSecret: undefined })}
          onDone={() => void finishReveal()}
        />
      ) : null}
    </>
  );
}

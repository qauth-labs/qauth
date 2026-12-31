import {
  Alert,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from '@qauth-labs/ui';
import {
  AddAppWizard,
  type ClientPlan,
  type CreateOutcome,
  isAppType,
} from '@qauth-labs/ui/client-wizard';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { SecretReveal } from '@qauth-labs/ui/interactive';
import { createFileRoute, Link, useRouter } from '@tanstack/react-router';
import { useEffect, useRef, useState } from 'react';

import {
  createdClientOf,
  createInputOf,
  type NewClientSearch,
  PORTAL_HOST,
  PORTAL_WIZARD_LINKS,
} from '../../components/add-app';
import { clientErrorMessage, mayHaveRun } from '../../components/client-error';
import {
  ClientForm,
  type ClientFormValues,
} from '../../components/client-form';
import {
  createClientFn,
  normalizeCreateInput,
} from '../../server/actions/clients';
import { portalIssuerFn } from '../../server/actions/portal-issuer';
import type {
  ClientWithSecret,
  CreateClientInput,
} from '../../server/auth-server-client';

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
    if (mayHaveRun(result.error)) return { ok: false, mayExist: true };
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

/**
 * That a client sent from the full form may exist, in the wizard's words, with
 * the way to the client list. It takes the focus: the form that had it is gone.
 */
function ClientMayExist() {
  const { t } = useTranslator();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.focus();
  }, []);
  return (
    <Alert
      ref={ref}
      tabIndex={-1}
      variant="warning"
      title={t('ui.client-wizard.review.may-exist')}
    >
      <p>{t('ui.client-wizard.review.unanswered')}</p>
      <p>
        <Link to="/clients" className="underline underline-offset-4">
          {t('ui.client-wizard.review.clients')}
        </Link>
      </p>
    </Alert>
  );
}

function AdvancedForm() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  // No answer came: the client may exist, so the form is not offered again.
  const [mayExist, setMayExist] = useState(false);
  // Holds the one-time secret response. Cleared (and never persisted) once the
  // developer acknowledges the secret display.
  const [created, setCreated] = useState<ClientWithSecret | null>(null);

  async function handleSubmit(values: ClientFormValues) {
    setError(undefined);
    let data: CreateClientInput;
    try {
      // The server function's own check, run first: once it is called, what it
      // throws cannot be told from a lost connection.
      data = normalizeCreateInput({
        name: values.name,
        description: values.description || null,
        redirectUris: values.redirectUris,
        scopes: values.scopes,
        grantTypes: values.grantTypes,
        tokenEndpointAuthMethod: values.tokenEndpointAuthMethod,
      });
    } catch (refused) {
      setError(
        refused instanceof Error ? refused.message : 'Some fields are invalid.'
      );
      return;
    }
    setBusy(true);
    // A call that throws, such as on a lost connection, gave no answer either.
    const result = await createClientFn({ data }).catch(() => null);
    setBusy(false);

    if (result === null) {
      setMayExist(true);
      return;
    }
    if (result.ok) {
      setCreated(result.data);
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
      return;
    }
    if (mayHaveRun(result.error)) {
      setMayExist(true);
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
          {mayExist ? (
            <ClientMayExist />
          ) : (
            <ClientForm
              submitLabel="Create client"
              busy={busy}
              error={error}
              onSubmit={(v) => void handleSubmit(v)}
              onCancel={() => void router.navigate({ to: '/clients' })}
            />
          )}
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

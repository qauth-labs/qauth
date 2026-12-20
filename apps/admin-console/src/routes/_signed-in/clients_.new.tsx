import { Alert, Button, Heading, Input, Label, Link, Text } from '@qauth-labs/ui';
import {
  AddAppWizard,
  type AppHost,
  type AppType,
  type ClientPlan,
  type CreatedClient,
  type CreateOutcome,
  environmentsWithin,
  isAppType,
} from '@qauth-labs/ui/client-wizard';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { SecretReveal } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { type FormEvent, useId, useState } from 'react';

import {
  describedChange,
  type DescribedField,
  ScreenHeading,
} from '../../components/administration';
import { useAskedReview } from '../../components/client-review';
import {
  clientPath,
  linesIn,
  offeredGrants,
  scopesIn,
  useClientFieldLabel,
  useEnvironmentName,
  useGrantName,
} from '../../components/clients';
import { ConsoleShell, headTranslator, pageTitle } from '../../components/console-shell';
import { FIELD_CLASS } from '../../components/realm-policy';
import { usersHref } from '../../components/users';
import { type ClientEnvironment, loadNewClient, type NewClientView } from '../../server/clients';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const newClient = createServerOnlyFn(loadNewClient);

/** The new-client page's query: an answer to open the wizard at, or the full form. */
interface NewClientSearch {
  readonly type?: AppType;
  readonly form?: 'advanced';
}

/**
 * Reads `/clients/new`'s query: `?type=<answer>` opens the wizard at that answer's details,
 * `?form=advanced` the full form. Anything else is dropped.
 */
function newClientSearch(raw: Record<string, unknown>): NewClientSearch {
  if (raw['form'] === 'advanced') return { form: 'advanced' };
  return isAppType(raw['type']) ? { type: raw['type'] } : {};
}

/**
 * A new client, `/clients/new` (#701, DEV-01, ADR-020 §3): the type-first wizard the developer
 * portal shows too (`@qauth-labs/ui/client-wizard`), or with `?form=advanced` the full form. The
 * admin console sets what the developer API does not: DPoP, the agent flag, the client's keys and
 * an environment within the realm's ceiling. Registering a client is a security operation: the
 * wizard's create waits on the review of the change, its diff and the step-up, and the client's
 * secret, answered once, is shown by the wizard's last step alone.
 */
export const Route = createFileRoute('/_signed-in/clients_/new')({
  validateSearch: newClientSearch,
  loader: () => newClient(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return { meta: [{ title: pageTitle(translator, translator.t('admin.clients.new.title')) }] };
  },
  component: NewClientPage,
});

function NewClientPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  const search = Route.useSearch();
  return (
    <ConsoleShell view={view} current="clients">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/clients')}>{t('admin.clients.back')}</Link>
        </p>
        <section aria-labelledby="new-client-heading" className="flex flex-col gap-6">
          <ScreenHeading
            id="new-client-heading"
            heading={t('admin.clients.new.heading')}
            body={t('admin.clients.new.body', { realm: view.selected.name })}
          />
          {search.form === 'advanced' ? (
            <AdvancedForm data={data} view={view} />
          ) : (
            <Wizard data={data} view={view} initialType={search.type} />
          )}
        </section>
      </div>
    </ConsoleShell>
  );
}

/** What the console may set on a new client: every setting, within the realm's ceiling. */
function hostOf(data: NewClientView): AppHost {
  return {
    environments: environmentsWithin(data.limits?.ceiling ?? 'production'),
    setsDpop: true,
    setsAgent: true,
    setsKeys: true,
  };
}

/** The body of `clients.create` for a plan: every member it sets. */
export function createBodyOf(plan: ClientPlan): Record<string, unknown> {
  return {
    name: plan.name,
    ...(plan.description === null ? {} : { description: plan.description }),
    redirectUris: [...plan.redirectUris],
    scopes: [...plan.scopes],
    grantTypes: [...plan.grantTypes],
    responseTypes: [...plan.responseTypes],
    tokenEndpointAuthMethod: plan.tokenEndpointAuthMethod,
    requirePkce: plan.requirePkce,
    dpopBoundAccessTokens: plan.dpopBoundAccessTokens,
    environment: plan.environment,
    isAgent: plan.isAgent,
    ...(plan.jwksUri === null ? {} : { jwksUri: plan.jwksUri }),
  };
}

/** The fields a new client's review shows: each member the body sets, which grants a new client power. */
function useCreateFields(): (body: Record<string, unknown>) => DescribedField[] {
  const label = useClientFieldLabel();
  return (body) =>
    Object.entries(body).map(([path, after]) => ({
      path,
      label: label(path) ?? path,
      before: null,
      after,
      direction: 'loosening' as const,
    }));
}

/**
 * The client as the wizard's last step shows it: its secret only when it authenticates with one,
 * so the page never holds a credential the client does not use.
 */
function createdOf(data: unknown): CreatedClient | undefined {
  if (typeof data !== 'object' || data === null) return undefined;
  const client = data as Record<string, unknown>;
  const { id, client_id: clientId, name, clientSecret, tokenEndpointAuthMethod } = client;
  if (typeof id !== 'string' || typeof clientId !== 'string' || typeof name !== 'string') {
    return undefined;
  }
  const takesSecret =
    tokenEndpointAuthMethod === 'client_secret_basic' ||
    tokenEndpointAuthMethod === 'client_secret_post';
  return {
    id,
    clientId,
    name,
    ...(takesSecret && typeof clientSecret === 'string' ? { clientSecret } : {}),
  };
}

function Wizard({
  data,
  view,
  initialType,
}: {
  readonly data: NewClientView;
  readonly view: ConsoleView;
  readonly initialType: AppType | undefined;
}) {
  const { t } = useTranslator();
  const fields = useCreateFields();
  const review = useAskedReview(view.csrf);

  async function create(plan: ClientPlan): Promise<CreateOutcome> {
    const body = createBodyOf(plan);
    const result = await review.ask({
      heading: t('admin.clients.create.review'),
      note: t('admin.clients.create.effect'),
      change: describedChange(
        'clients.create',
        { path: { realmId: data.realm.id }, body },
        data.security,
        fields(body)
      ),
    });
    if (result === null) return { ok: false, message: t('admin.clients.create.left') };
    const client = createdOf(result.data);
    if (client === undefined) return { ok: false, message: t('admin.clients.create.unread') };
    return { ok: true, client };
  }

  return (
    <>
      <AddAppWizard
        host={hostOf(data)}
        create={create}
        links={{
          clients: usersHref(view, '/clients'),
          advanced: usersHref(view, '/clients/new', { form: 'advanced' }),
          client: (id) => usersHref(view, clientPath(id), { done: 'created' }),
        }}
        {...(data.realm.issuer === null ? {} : { issuer: data.realm.issuer })}
        {...(initialType === undefined ? {} : { initialType })}
      />
      {review.element}
    </>
  );
}

/** The full form's draft: the members a new client needs, which its page then changes. */
interface AdvancedDraft {
  readonly name: string;
  readonly description: string;
  readonly tokenEndpointAuthMethod: string;
  readonly grantTypes: readonly string[];
  readonly redirectUris: string;
  readonly scopes: string;
  readonly environment: ClientEnvironment;
}

/**
 * The full form, for an admin who knows what they want: the name, the authentication method, the
 * grants, the redirect URIs, the scopes and the environment. The client's page sets the rest.
 */
function AdvancedForm({
  data,
  view,
}: {
  readonly data: NewClientView;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const id = useId();
  const fields = useCreateFields();
  const environmentName = useEnvironmentName();
  const host = hostOf(data);
  const review = useAskedReview(view.csrf);
  const [draft, setDraft] = useState<AdvancedDraft>({
    name: '',
    description: '',
    tokenEndpointAuthMethod: 'client_secret_basic',
    grantTypes: ['authorization_code', 'refresh_token'],
    redirectUris: '',
    scopes: 'openid profile email',
    environment: host.environments[host.environments.length - 1] ?? 'production',
  });
  const [missing, setMissing] = useState(false);
  const [created, setCreated] = useState<CreatedClient | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const set = <K extends keyof AdvancedDraft>(key: K, value: AdvancedDraft[K]) =>
    setDraft((current) => ({ ...current, [key]: value }));
  const grantLabel = useGrantName();

  async function submit(event: FormEvent) {
    event.preventDefault();
    setFailed(null);
    if (draft.name.trim() === '' || draft.grantTypes.length === 0) {
      setMissing(true);
      return;
    }
    setMissing(false);
    const body: Record<string, unknown> = {
      name: draft.name.trim(),
      ...(draft.description.trim() === '' ? {} : { description: draft.description.trim() }),
      tokenEndpointAuthMethod: draft.tokenEndpointAuthMethod,
      grantTypes: [...draft.grantTypes],
      ...(draft.grantTypes.includes('authorization_code') ? { responseTypes: ['code'] } : {}),
      redirectUris: linesIn(draft.redirectUris),
      scopes: scopesIn(draft.scopes),
      environment: draft.environment,
    };
    const result = await review.ask({
      heading: t('admin.clients.create.review'),
      note: t('admin.clients.create.effect'),
      change: describedChange(
        'clients.create',
        { path: { realmId: data.realm.id }, body },
        data.security,
        fields(body)
      ),
    });
    if (result === null) return;
    const client = createdOf(result.data);
    if (client === undefined) {
      setFailed(t('admin.clients.create.unread'));
      return;
    }
    if (client.clientSecret === undefined) {
      window.location.assign(usersHref(view, clientPath(client.id), { done: 'created' }));
      return;
    }
    setCreated(client);
  }

  return (
    <>
      <form
        aria-labelledby={`${id}-heading`}
        noValidate
        onSubmit={(event) => void submit(event)}
        className="flex flex-col gap-4"
      >
        <Heading level={2} id={`${id}-heading`}>
          {t('admin.clients.advanced.heading')}
        </Heading>
        <Text>{t('admin.clients.advanced.body')}</Text>
        {missing ? <Alert variant="error">{t('admin.clients.advanced.missing')}</Alert> : null}
        {failed === null ? null : <Alert variant="error">{failed}</Alert>}
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-name`}>{t('admin.clients.field.name')}</Label>
          <Input
            id={`${id}-name`}
            value={draft.name}
            onChange={(event) => set('name', event.target.value)}
            disabled={review.open}
            className="sm:max-w-96"
          />
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-description`}>{t('admin.clients.field.description')}</Label>
          <Input
            id={`${id}-description`}
            value={draft.description}
            onChange={(event) => set('description', event.target.value)}
            disabled={review.open}
            className="sm:max-w-96"
          />
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-method`}>{t('admin.clients.field.auth-method')}</Label>
          <select
            id={`${id}-method`}
            value={draft.tokenEndpointAuthMethod}
            onChange={(event) => set('tokenEndpointAuthMethod', event.target.value)}
            disabled={review.open}
            className={FIELD_CLASS}
          >
            <option value="client_secret_basic">{t('admin.clients.auth.basic')}</option>
            <option value="client_secret_post">{t('admin.clients.auth.post')}</option>
            <option value="private_key_jwt">{t('admin.clients.auth.private-key-jwt')}</option>
            <option value="none">{t('admin.clients.auth.none')}</option>
          </select>
        </div>
        <fieldset className="m-0 flex min-w-0 flex-col gap-2 border-0 p-0">
          <legend className="text-foreground mb-1 text-sm font-medium">
            {t('admin.clients.field.grants')}
          </legend>
          {offeredGrants([], data.grants).map((grant) => (
            <div key={grant} className="flex items-start gap-2">
              <input
                id={`${id}-grant-${grant}`}
                type="checkbox"
                checked={draft.grantTypes.includes(grant)}
                disabled={review.open}
                onChange={(event) =>
                  set(
                    'grantTypes',
                    event.target.checked
                      ? [...draft.grantTypes, grant]
                      : draft.grantTypes.filter((held) => held !== grant)
                  )
                }
                className="accent-primary mt-0.5 size-5 shrink-0"
              />
              <label htmlFor={`${id}-grant-${grant}`} className="text-foreground text-sm">
                {grantLabel(grant)}
              </label>
            </div>
          ))}
        </fieldset>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-redirects`}>{t('admin.clients.field.redirect-uris')}</Label>
          <textarea
            id={`${id}-redirects`}
            value={draft.redirectUris}
            onChange={(event) => set('redirectUris', event.target.value)}
            disabled={review.open}
            spellCheck={false}
            aria-describedby={`${id}-redirects-help`}
            className="rounded-control border-input bg-background text-foreground min-h-24 w-full max-w-full border px-2 py-1 font-mono text-sm sm:max-w-xl"
          />
          <p id={`${id}-redirects-help`} className="text-muted-foreground text-sm">
            {t('admin.clients.lines-help')}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-scopes`}>{t('admin.clients.field.scopes')}</Label>
          <Input
            id={`${id}-scopes`}
            value={draft.scopes}
            onChange={(event) => set('scopes', event.target.value)}
            disabled={review.open}
            className="sm:max-w-96"
          />
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-environment`}>{t('admin.clients.field.environment')}</Label>
          <select
            id={`${id}-environment`}
            value={draft.environment}
            onChange={(event) => set('environment', event.target.value as ClientEnvironment)}
            disabled={review.open}
            className={FIELD_CLASS}
          >
            {host.environments.map((environment) => (
              <option key={environment} value={environment}>
                {environmentName(environment)}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-wrap gap-4">
          <Button type="submit" disabled={review.open}>
            {t('admin.clients.review')}
          </Button>
          <Link href={usersHref(view, '/clients/new')}>{t('admin.clients.advanced.wizard')}</Link>
        </div>
      </form>
      {review.element}
      {created === null ? null : (
        <SecretReveal
          title={t('admin.clients.advanced.created')}
          clientId={created.clientId}
          clientSecret={created.clientSecret}
          onDone={() => {
            const target = usersHref(view, clientPath(created.id), { done: 'created' });
            setCreated(null);
            window.location.assign(target);
          }}
        />
      )}
    </>
  );
}

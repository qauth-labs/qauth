import { Alert, Button, Heading, Link, Text } from '@qauth-labs/ui';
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
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';

import {
  describedChange,
  type DescribedField,
  ScreenHeading,
} from '../../components/administration';
import { useAskedReview } from '../../components/client-review';
import {
  clientPath,
  newClientBodyOf,
  type NewClientDraft,
  NewClientFields,
  type NewClientProblems,
  newClientProblemsOf,
  useClientFieldLabel,
} from '../../components/clients';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { usersHref } from '../../components/users';
import { loadNewClient, type NewClientView } from '../../server/clients';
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
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.clients.new.title')),
        },
      ],
    };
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
          <Link href={usersHref(view, '/clients')}>
            {t('admin.clients.back')}
          </Link>
        </p>
        <section
          aria-labelledby="new-client-heading"
          className="flex flex-col gap-6"
        >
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
function useCreateFields(): (
  body: Record<string, unknown>
) => DescribedField[] {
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
  const {
    id,
    client_id: clientId,
    name,
    clientSecret,
    tokenEndpointAuthMethod,
  } = client;
  if (
    typeof id !== 'string' ||
    typeof clientId !== 'string' ||
    typeof name !== 'string'
  ) {
    return undefined;
  }
  const takesSecret =
    tokenEndpointAuthMethod === 'client_secret_basic' ||
    tokenEndpointAuthMethod === 'client_secret_post';
  return {
    id,
    clientId,
    name,
    ...(takesSecret && typeof clientSecret === 'string'
      ? { clientSecret }
      : {}),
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
    if (result.kind === 'left') {
      return result.mayHaveRun
        ? { ok: false, mayExist: true }
        : { ok: false, message: t('admin.clients.create.left') };
    }
    const client = createdOf(result.data);
    if (client === undefined) {
      return {
        ok: false,
        mayExist: true,
        message: t('admin.clients.create.unread'),
      };
    }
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

/**
 * That a client created from the full form may exist, in the wizard's words, with the way to the
 * client list. It takes the focus: the review that had it is gone.
 */
function ClientMayExist({
  message,
  clients,
}: {
  readonly message: string;
  /** The client list. */
  readonly clients: string;
}) {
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
      <p>{message}</p>
      <p>
        <Link href={clients}>{t('ui.client-wizard.review.clients')}</Link>
      </p>
    </Alert>
  );
}

/**
 * The full form, for an admin who knows what they want: the name, the authentication method, the
 * grants, the redirect URIs, the scopes and the environment. The client's page sets the rest. Once
 * the client may exist, the form is kept to compare with the client list and sends nothing more.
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
  const host = hostOf(data);
  const review = useAskedReview(view.csrf);
  const [draft, setDraft] = useState<NewClientDraft>({
    name: '',
    description: '',
    tokenEndpointAuthMethod: 'client_secret_basic',
    grantTypes: ['authorization_code', 'refresh_token'],
    redirectUris: '',
    scopes: 'openid profile email',
    environment:
      host.environments[host.environments.length - 1] ?? 'production',
    jwksUri: '',
  });
  const [problems, setProblems] = useState<NewClientProblems>({});
  const [created, setCreated] = useState<CreatedClient | null>(null);
  const [mayExist, setMayExist] = useState<string | null>(null);
  const set = <K extends keyof NewClientDraft>(
    key: K,
    value: NewClientDraft[K]
  ) => setDraft((current) => ({ ...current, [key]: value }));

  async function submit(event: FormEvent) {
    event.preventDefault();
    const found = newClientProblemsOf(draft);
    setProblems(found);
    if (Object.keys(found).length > 0) return;
    const body = newClientBodyOf(draft);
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
    if (result.kind === 'left') {
      if (result.mayHaveRun)
        setMayExist(t('ui.client-wizard.review.unanswered'));
      return;
    }
    const client = createdOf(result.data);
    if (client === undefined) {
      setMayExist(t('admin.clients.create.unread'));
      return;
    }
    if (client.clientSecret === undefined) {
      window.location.assign(
        usersHref(view, clientPath(client.id), { done: 'created' })
      );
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
        {Object.keys(problems).length > 0 ? (
          <Alert variant="error">{t('admin.clients.problem.summary')}</Alert>
        ) : null}
        {mayExist === null ? null : (
          <ClientMayExist
            message={mayExist}
            clients={usersHref(view, '/clients')}
          />
        )}
        <NewClientFields
          draft={draft}
          set={set}
          problems={problems}
          disabled={review.open || mayExist !== null}
          environments={host.environments}
          grants={data.grants}
        />
        {mayExist === null ? (
          <div className="flex flex-wrap gap-4">
            <Button type="submit" disabled={review.open}>
              {t('admin.clients.review')}
            </Button>
            <Link href={usersHref(view, '/clients/new')}>
              {t('admin.clients.advanced.wizard')}
            </Link>
          </div>
        ) : null}
      </form>
      {review.element}
      {created === null ? null : (
        <SecretReveal
          title={t('admin.clients.advanced.created')}
          clientId={created.clientId}
          clientSecret={created.clientSecret}
          onForget={() => setCreated({ ...created, clientSecret: undefined })}
          onDone={() => {
            const target = usersHref(view, clientPath(created.id), {
              done: 'created',
            });
            setCreated(null);
            window.location.assign(target);
          }}
        />
      )}
    </>
  );
}

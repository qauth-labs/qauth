import { Alert, Button, CopyField, FormField, Input } from '@qauth-labs/ui';
import {
  createFileRoute,
  Link,
  redirect,
  useRouter,
} from '@tanstack/react-router';
import {
  type FormEvent,
  type ReactNode,
  useId,
  useState,
  useSyncExternalStore,
} from 'react';

import {
  explainFailure,
  type FlowTestFailure,
} from '../../components/flow-test-errors';
import { type StepState, stepStates } from '../../components/flow-test-steps';
import { FlowTestResponse } from '../../components/flow-test-token';
import {
  discardFlowTestFn,
  exchangeFlowTestFn,
  flowTestConsoleFn,
  type FlowTestConsoleView,
  type FlowTestRealm,
  type FlowTestRunView,
  type FlowTestSelectedClient,
  startFlowTestFn,
} from '../../server/actions/flow-test';

/** `/flow-test`'s query: the client picked, and why the browser came back with no run. */
export interface FlowTestPageSearch {
  client?: string | undefined;
  returned?: 'no_run' | undefined;
}

function flowTestPageSearch(raw: Record<string, unknown>): FlowTestPageSearch {
  const client = raw['client'];
  return {
    client:
      typeof client === 'string' && client.length <= 64 ? client : undefined,
    returned: raw['returned'] === 'no_run' ? 'no_run' : undefined,
  };
}

export const Route = createFileRoute('/_authed/flow-test')({
  validateSearch: flowTestPageSearch,
  loaderDeps: ({ search }) => ({ client: search.client }),
  loader: async ({ deps }): Promise<FlowTestConsoleView> => {
    const view = await flowTestConsoleFn({ data: { client: deps.client } });
    if (view.kind === 'unauthenticated') throw redirect({ to: '/login' });
    return view;
  },
  component: FlowTestPage,
});

/**
 * The flow test console (#715, ADR-020 §3): a developer runs the
 * authorization code flow with PKCE against one of their own clients and
 * sees each step: the request the portal builds, the realm's answer and its
 * checks, the code exchange, and the tokens, decoded in the browser.
 *
 * The portal's server runs the flow and decides whether a client may run: a
 * client whose effective environment is `production` runs only in the
 * sandbox realm, so the console never makes a live realm's production
 * tokens. `state` and the code verifier stay on the server; a client secret
 * is pasted for one run and kept nowhere.
 */
function FlowTestPage() {
  const view = Route.useLoaderData();
  const search = Route.useSearch();

  return (
    <main className="mx-auto max-w-3xl px-6 py-10">
      <div className="mb-8">
        <h1 className="text-foreground text-3xl leading-tight">
          Flow test console
        </h1>
        <p className="text-body mt-2 text-sm">
          Run the authorization code flow with PKCE against one of your clients
          and see each step: the request, the realm’s answer, the code exchange
          and the tokens. Development and staging clients run here; a production
          client runs only in the sandbox realm.
        </p>
      </div>
      {search.returned === 'no_run' ? (
        <div className="mb-6">
          <Alert
            variant="warning"
            title={explainFailure({ stage: 'console', error: 'no_run' }).title}
          >
            {explainFailure({ stage: 'console', error: 'no_run' }).hint}
          </Alert>
        </div>
      ) : null}
      {view.kind === 'not-set-up' ? (
        <Alert variant="info" title="Sign-in is not set up on this portal.">
          The console runs flows against the realm this portal signs in to, and
          this portal has none set up.
        </Alert>
      ) : view.kind === 'unavailable' ? (
        <Alert variant="error" title="The realm could not be read.">
          {
            explainFailure({ stage: 'console', error: 'realm_unavailable' })
              .hint
          }
        </Alert>
      ) : view.kind === 'ready' ? (
        <FlowTestConsole view={view} />
      ) : null}
    </main>
  );
}

type ReadyView = Extract<FlowTestConsoleView, { kind: 'ready' }>;

function FlowTestConsole({ view }: { view: ReadyView }) {
  return (
    <div className="space-y-10">
      <RealmPanel realm={view.realm} twinUrl={view.twinUrl} />
      {view.run === null ? (
        <ClientPicker view={view} />
      ) : (
        <RunPanel
          key={view.run.authorizationUrl}
          run={view.run}
          callbackUrl={view.callbackUrl}
        />
      )}
    </div>
  );
}

/**
 * The active realm and the Sandbox/Live switch (ADM-06, ADR-019 Decision 11):
 * on a realm paired with a sandbox, or on the sandbox, Live and Sandbox, the
 * active one marked current and the other a link to its own portal, which
 * signs in to that realm (the two share no users).
 */
function RealmPanel({
  realm,
  twinUrl,
}: {
  realm: FlowTestRealm;
  twinUrl: string | null;
}) {
  const tab = (on: boolean) =>
    `inline-flex min-h-10 items-center px-3 text-sm font-medium ${
      on
        ? 'bg-primary text-primary-foreground'
        : 'text-foreground hover:bg-muted'
    }`;
  const other = (label: string) =>
    twinUrl === null ? (
      <span className={`${tab(false)} text-muted-foreground`}>{label}</span>
    ) : (
      <a href={twinUrl} className={tab(false)}>
        {label}
      </a>
    );
  return (
    <section aria-labelledby="flow-test-realm" className="space-y-3">
      <h2 id="flow-test-realm" className="text-foreground text-xl">
        Realm
      </h2>
      <dl className="text-body grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="font-medium">Active realm</dt>
        <dd className="wrap-anywhere">
          {realm.name}{' '}
          <span className="text-muted-foreground">({realm.issuer})</span>
        </dd>
        <dt className="font-medium">Runs here</dt>
        <dd>{realm.flowTestEnvironments.join(', ')} clients</dd>
      </dl>
      {realm.pairedRealm === null ? (
        <p className="text-body text-sm">
          This realm has no sandbox, so a production client of it cannot run
          here.
        </p>
      ) : (
        <nav
          aria-label="Sandbox or live realm"
          data-environment-switch={realm.sandbox ? 'sandbox' : 'live'}
          className="flex flex-wrap items-center gap-3"
        >
          <ul className="rounded-control border-border flex max-w-full flex-wrap overflow-hidden border">
            <li>
              {realm.sandbox ? (
                other('Live')
              ) : (
                <span aria-current="true" className={tab(true)}>
                  Live
                </span>
              )}
            </li>
            <li>
              {realm.sandbox ? (
                <span aria-current="true" className={tab(true)}>
                  Sandbox
                </span>
              ) : (
                other('Sandbox')
              )}
            </li>
          </ul>
          <span className="text-body text-sm">
            {realm.sandbox ? 'Live realm: ' : 'Sandbox realm: '}
            {realm.pairedRealm.name}
            {twinUrl === null
              ? ' (its portal is not linked from this one)'
              : null}
          </span>
        </nav>
      )}
    </section>
  );
}

/** Why a run stopped or was refused: the OAuth error, what it means and what to do. */
function FailureAlert({ failure }: { failure: FlowTestFailure }) {
  const explanation = explainFailure(failure);
  return (
    <Alert variant="error" title={explanation.title}>
      <span>
        Error: <code className="font-mono">{failure.error}</code>
        {failure.description === undefined ? null : (
          <> — {failure.description}</>
        )}
      </span>
      <span>{explanation.hint}</span>
    </Alert>
  );
}

/** Step 1: the client and its scopes. A `GET` form picks the client, so it works without a script. */
function ClientPicker({ view }: { view: ReadyView }) {
  const router = useRouter();
  const pickerId = useId();
  if (view.clients.length === 0) {
    return (
      <section aria-labelledby="flow-test-pick" className="space-y-3">
        <h2 id="flow-test-pick" className="text-foreground text-xl">
          1. Pick a client
        </h2>
        <p className="text-body text-sm">
          You have no client yet. <Link to="/clients/new">Register one</Link>{' '}
          with the authorization code grant and the redirect URI below, then
          come back.
        </p>
        <CopyField label="redirect URI" value={view.callbackUrl} />
      </section>
    );
  }
  return (
    <section aria-labelledby="flow-test-pick" className="space-y-4">
      <h2 id="flow-test-pick" className="text-foreground text-xl">
        1. Pick a client
      </h2>
      <form
        method="get"
        action="/flow-test"
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          const client = new FormData(event.currentTarget).get('client');
          void router.navigate({
            to: '/flow-test',
            search:
              typeof client === 'string' && client !== '' ? { client } : {},
          });
        }}
      >
        <div className="flex min-w-0 flex-1 flex-col gap-1.5">
          <label
            htmlFor={pickerId}
            className="text-foreground text-sm font-medium"
          >
            Client
          </label>
          <select
            id={pickerId}
            name="client"
            defaultValue={view.selected?.id ?? ''}
            className="rounded-control border-input bg-card focus-visible:border-ring flex h-9 w-full border px-3 text-base md:text-sm"
          >
            <option value="">Choose a client</option>
            {view.clients.map((client) => (
              <option key={client.id} value={client.id}>
                {client.name} ({client.clientId}, {client.environment})
              </option>
            ))}
          </select>
        </div>
        <Button type="submit" variant="outline">
          Open
        </Button>
      </form>
      {view.selected === undefined ? (
        <FailureAlert
          failure={{ stage: 'console', error: 'client_not_found' }}
        />
      ) : view.selected === null ? (
        <div className="space-y-2">
          <p className="text-body text-sm">
            The client must list this redirect URI for the console to run it:
          </p>
          <CopyField label="redirect URI" value={view.callbackUrl} />
        </div>
      ) : (
        <SelectedClient
          key={view.selected.id}
          client={view.selected}
          callbackUrl={view.callbackUrl}
        />
      )}
    </section>
  );
}

/** The picked client: its facts, why it may not run, its scopes and the start button. */
function SelectedClient({
  client,
  callbackUrl,
}: {
  client: FlowTestSelectedClient;
  callbackUrl: string;
}) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<FlowTestFailure | null>(null);
  const failed = refusal ?? client.refusal;

  async function start(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const scopes = form
      .getAll('scope')
      .filter((value): value is string => typeof value === 'string');
    setBusy(true);
    setRefusal(null);
    try {
      const answer = await startFlowTestFn({
        data: { clientId: client.id, scopes },
      });
      if (answer.kind === 'unauthenticated') {
        await router.navigate({ to: '/login' });
        return;
      }
      if (answer.kind === 'refused') {
        setRefusal(answer.failure);
        return;
      }
      if (answer.kind === 'forbidden') {
        setRefusal({ stage: 'console', error: 'realm_unavailable' });
        return;
      }
      await router.invalidate();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <dl className="text-body grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="font-medium">Client ID</dt>
        <dd className="font-mono wrap-anywhere">{client.clientId}</dd>
        <dt className="font-medium">Environment</dt>
        <dd>{client.environment}</dd>
        <dt className="font-medium">Authentication</dt>
        <dd>
          {client.confidential
            ? `${client.authMethod}: you paste its secret for the exchange`
            : 'none (a public client)'}
        </dd>
        <dt className="font-medium">Redirect URI</dt>
        <dd>{client.redirectRegistered ? 'registered' : 'not registered'}</dd>
      </dl>
      <div className="space-y-2">
        <p className="text-body text-sm">
          The console’s redirect URI, which the client must list:
        </p>
        <CopyField label="redirect URI" value={callbackUrl} />
        {client.redirectRegistered ? null : (
          <p className="text-body text-sm">
            Add it on{' '}
            <Link to="/clients/$clientId" params={{ clientId: client.id }}>
              the client’s page
            </Link>
            , then open the client here again.
          </p>
        )}
      </div>
      {failed === null ? null : <FailureAlert failure={failed} />}
      <form onSubmit={(event) => void start(event)} className="space-y-4">
        {client.scopes.length === 0 ? (
          <p className="text-body text-sm">
            The client has no scopes: the run asks for none.
          </p>
        ) : (
          <fieldset
            className="space-y-2"
            disabled={busy || client.refusal !== null}
          >
            <legend className="text-foreground text-sm font-medium">
              Scopes to ask for
            </legend>
            {client.scopes.map((scope) => (
              <label
                key={scope}
                className="text-body flex items-center gap-2 text-sm"
              >
                <input
                  type="checkbox"
                  name="scope"
                  value={scope}
                  defaultChecked
                />
                <span className="font-mono">{scope}</span>
              </label>
            ))}
          </fieldset>
        )}
        <Button type="submit" disabled={busy || client.refusal !== null}>
          {busy ? 'Building the request…' : 'Build the authorization request'}
        </Button>
      </form>
    </div>
  );
}

/** One step of a run: its number and name, and whether it is done, current, stopped or to come. */
function Step({
  number,
  title,
  state,
  children,
}: {
  number: number;
  title: string;
  state: StepState;
  children?: ReactNode;
}) {
  const label = {
    done: 'Done',
    current: 'Now',
    stopped: 'Stopped',
    waiting: 'To come',
  }[state];
  return (
    <li
      className="border-border space-y-3 border-s-2 ps-4"
      aria-current={state === 'current' ? 'step' : undefined}
    >
      <h3 className="text-foreground text-base font-medium">
        {number}. {title}{' '}
        <span className="text-muted-foreground text-xs font-normal tracking-wide uppercase">
          ({label})
        </span>
      </h3>
      {children}
    </li>
  );
}

const noSubscription = () => () => undefined;

/**
 * A time of day in the reader's own time zone. The server renders it in UTC
 * and the browser in its zone once hydrated, so the two renders agree and
 * the page is not rendered again on the client.
 */
function LocalTime({ epochSeconds }: { epochSeconds: number }) {
  const hydrated = useSyncExternalStore(
    noSubscription,
    () => true,
    () => false
  );
  const at = new Date(epochSeconds * 1000);
  const iso = at.toISOString();
  return (
    <time dateTime={iso}>
      {hydrated ? at.toLocaleTimeString() : `${iso.slice(11, 19)} UTC`}
    </time>
  );
}

/** Steps 2 to 5: the request, the realm's answer and its checks, the exchange and the tokens. */
function RunPanel({
  run,
  callbackUrl,
}: {
  run: FlowTestRunView;
  callbackUrl: string;
}) {
  const router = useRouter();
  const secretId = useId();
  const [busy, setBusy] = useState(false);
  const [response, setResponse] = useState<Readonly<
    Record<string, string | number | boolean>
  > | null>(null);
  const [failure, setFailure] = useState<FlowTestFailure | null>(null);
  const [secretMissing, setSecretMissing] = useState(false);
  const shownFailure = failure ?? run.failure;
  const states = stepStates(run.step, shownFailure);

  async function exchange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const field = new FormData(event.currentTarget).get('secret');
    const secret = typeof field === 'string' ? field : '';
    // The field is emptied at once: the secret is held only by this request.
    event.currentTarget.reset();
    setBusy(true);
    setSecretMissing(false);
    try {
      const answer = await exchangeFlowTestFn({
        data: secret === '' ? {} : { secret },
      });
      if (answer.kind === 'unauthenticated') {
        await router.navigate({ to: '/login' });
        return;
      }
      if (answer.kind === 'needs-secret') {
        setSecretMissing(true);
        return;
      }
      if (answer.kind === 'no-code') {
        // The run ended (it expired, or another tab started over): say so
        // where the picker shows, since this panel goes with the run.
        await router.navigate({
          to: '/flow-test',
          search: { client: run.client.id, returned: 'no_run' },
        });
        await router.invalidate();
        return;
      }
      if (answer.kind === 'forbidden') {
        setFailure({ stage: 'console', error: 'realm_unavailable' });
        return;
      }
      if (answer.kind === 'exchanged') setResponse(answer.response);
      if (answer.kind === 'failed') setFailure(answer.run.failure);
      await router.invalidate();
    } finally {
      setBusy(false);
    }
  }

  async function startOver() {
    setBusy(true);
    try {
      await discardFlowTestFn();
      await router.navigate({
        to: '/flow-test',
        search: { client: run.client.id },
      });
      await router.invalidate();
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="flow-test-run" className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="flow-test-run" className="text-foreground text-xl">
          Run of {run.client.name}
        </h2>
        <Button
          variant="outline"
          onClick={() => void startOver()}
          disabled={busy}
        >
          Start over
        </Button>
      </div>
      <p className="text-body text-sm">
        <span className="font-mono">{run.client.clientId}</span>,{' '}
        {run.client.environment}. The run ends at{' '}
        <LocalTime epochSeconds={run.expiresAt} />.
      </p>
      {shownFailure === null ? null : <FailureAlert failure={shownFailure} />}
      <ol className="space-y-6">
        <Step number={1} title="Authorization request" state="done">
          <p className="text-body text-sm">
            The portal made a random <code>state</code> and a PKCE code
            verifier, and keeps both on its server. The request carries the
            state and the verifier’s S256 challenge.
          </p>
          <table className="text-body w-full text-start text-sm">
            <caption className="sr-only">
              Parameters of the authorization request
            </caption>
            <thead>
              <tr>
                <th scope="col" className="py-1 pe-4 font-medium">
                  Parameter
                </th>
                <th scope="col" className="py-1 font-medium">
                  Value
                </th>
              </tr>
            </thead>
            <tbody>
              {run.parameters.map((parameter) => (
                <tr key={parameter.name} className="border-border border-t">
                  <td className="py-1 pe-4 font-mono">{parameter.name}</td>
                  <td className="py-1 font-mono wrap-anywhere">
                    {parameter.value}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Step>
        <Step number={2} title="Sign in at the realm" state={states[2]}>
          {run.step === 'authorizing' ? (
            <>
              <p className="text-body text-sm">
                Your browser goes to the realm, signs in as a user of it and
                comes back to{' '}
                <span className="font-mono wrap-anywhere">{callbackUrl}</span>.
              </p>
              <a
                href={run.authorizationUrl}
                className="bg-primary text-primary-foreground rounded-control inline-flex min-h-10 items-center px-4 text-sm font-medium"
              >
                Go to the realm
              </a>
            </>
          ) : null}
        </Step>
        <Step number={3} title="Check the answer" state={states[3]}>
          {run.checks === null ? null : (
            <ul className="text-body list-disc ps-5 text-sm">
              <li>
                <code>state</code> matched the run’s.
              </li>
              <li>
                {run.checks.iss === 'matched' ? (
                  <>
                    <code>iss</code> named the realm ({run.issuer}).
                  </>
                ) : (
                  <>
                    The realm sends no <code>iss</code> (it does not say it
                    supports RFC 9207).
                  </>
                )}
              </li>
              <li>A code came back; it stays on the portal’s server.</li>
            </ul>
          )}
        </Step>
        <Step number={4} title="Exchange the code" state={states[4]}>
          {run.step === 'code_received' ? (
            <form
              onSubmit={(event) => void exchange(event)}
              className="space-y-3"
            >
              {run.needsSecret ? (
                <FormField
                  label="Client secret, for this run only"
                  htmlFor={secretId}
                  error={
                    secretMissing
                      ? 'Paste the client secret to exchange the code.'
                      : undefined
                  }
                  helperText="Sent once with the token request; the portal keeps it nowhere."
                >
                  <Input
                    id={secretId}
                    name="secret"
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={512}
                    required
                  />
                </FormField>
              ) : null}
              <Button type="submit" disabled={busy}>
                {busy ? 'Exchanging…' : 'Exchange the code'}
              </Button>
            </form>
          ) : null}
        </Step>
        <Step number={5} title="Tokens" state={states[5]}>
          {response !== null ? (
            <FlowTestResponse response={response} />
          ) : run.step === 'finished' ? (
            <p className="text-body text-sm">
              The response was shown once and is not kept. Start over for new
              tokens.
            </p>
          ) : null}
        </Step>
      </ol>
    </section>
  );
}

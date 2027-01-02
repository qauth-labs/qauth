import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import {
  type ClientAccessList,
  type ClientAccessOutcome,
  ClientSecretsPanel,
  type ClientSecretsState,
  ClientSessionsPanel,
} from '@qauth-labs/ui/client-access';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';

import {
  ChangeOutcome,
  describedChange,
  ListFailureNotice,
  OutOfDateNotice,
  type RefusedResult,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import {
  agentTypesFor,
  ClientAgentForm,
  useAgentFieldText,
} from '../../components/client-agent';
import { ClientLogoSection } from '../../components/client-logo';
import {
  type AskedReview,
  useAskedReview,
} from '../../components/client-review';
import { ServiceAccountRolesSection } from '../../components/client-service-roles';
import {
  ClientSignInForm,
  useSignInPolicyText,
} from '../../components/client-sign-in';
import {
  CimdNotice,
  ClientAccessForm,
  ClientKeysForm,
  clientPath,
  clientPreviewOf,
  ClientSettingsForm,
  EffectiveEnvironment,
  GrantNames,
  useClientFieldLabel,
  useClientKindName,
  useClientStatusName,
  useEnvironmentName,
} from '../../components/clients';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { MappersTab } from '../../components/mappers';
import {
  previewOperation,
  runSecurityOperation,
  StepUpOutcome,
} from '../../components/step-up';
import { usersHref } from '../../components/users';
import {
  CLIENT_TABS,
  clientKindOf,
  type ClientsDone,
  clientStatusOf,
  type ClientTab,
  type ClientTabPage,
  type ClientView,
  loadClient,
  type ServiceAccountRoles,
  takesSecret,
} from '../../server/clients';
import type { ConsoleView } from '../../server/console-data';
import type { StepUpResult } from '../../server/step-up';
import { useConsoleView } from '../_signed-in';

const client = createServerOnlyFn(loadClient);

/**
 * A client's page, `/clients/<id>` (#701, ADR-020 §3): its facts and its
 * tabs. Settings: the name, the description, the verified domain, the
 * back-channel logout URI, the environment with what the realm's ceiling
 * makes of it, the token lifetimes within the realm's, the ID token algorithm
 * and the introspection budget; then its own sign-in policy, never looser than
 * the realm's, and its logo, which an upload saves at once (#1511). Access: the redirect and post-logout URIs, the
 * flows, the scopes, PKCE and DPoP, first-party trust and the resources it may
 * report on. Agent: whether it is an agent, its mode, the agent types it may
 * start and the rights it may hold (#1741).
 * Credentials: how the client authenticates, its keys, and its secrets with
 * two-secret rotation (DEV-04). Sessions: who is signed in to it and its
 * refresh families, revoked one at a time or all at once (DEV-05). Roles: its
 * client roles, and the roles its service account holds (#1511). Mappers: its token mappers, which add claims or an audience
 * to its tokens, with their preview (#704). Danger zone: suspending, enabling
 * and deleting it.
 *
 * Every change is reviewed before it runs: a change of its settings through
 * the admin API's preview (`clients.preview`), any other from the request it
 * sends, each with its diff and, for a security operation, the step-up. A
 * change names the client's version as the page read it (`If-Match`), so a
 * change made since is refused, never overwritten. A client registered from a
 * Client ID Metadata Document is read-only: its document is where it changes.
 */
export const Route = createFileRoute('/_signed-in/clients_/$clientId')({
  loader: ({ params }) => client(params.clientId),
  shouldReload: false,
  head: ({ matches, loaderData }) => {
    const translator = headTranslator(matches);
    const tab =
      loaderData?.kind === 'shown'
        ? tabName(translator.t, loaderData.tab)
        : undefined;
    const title = pageTitle(
      translator,
      translator.t('admin.clients.client.title'),
      tab
    );
    return { meta: [{ title }] };
  },
  component: ClientPage,
});

function ClientPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="clients">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/clients')}>
            {t('admin.clients.back')}
          </Link>
        </p>
        {data.kind === 'shown' ? (
          <ClientScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="client-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="client-heading"
              heading={t('admin.clients.not-found.heading')}
              body={t('admin.clients.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="client-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="client-heading">
              {t('admin.clients.client.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.clients.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownClient = Extract<ClientView, { readonly kind: 'shown' }>;

/**
 * A tab's name, on the tab and in the page's title. It takes `t` and is no
 * hook, since a route's `head` runs outside the page's components. Each key is
 * written out, so the catalog check reads it.
 */
function tabName(t: Translator['t'], tab: ClientTab): string {
  switch (tab) {
    case 'settings':
      return t('admin.clients.tab.settings');
    case 'access':
      return t('admin.clients.tab.access');
    case 'agent':
      return t('admin.clients.tab.agent');
    case 'credentials':
      return t('admin.clients.tab.credentials');
    case 'sessions':
      return t('admin.clients.tab.sessions');
    case 'roles':
      return t('admin.clients.tab.roles');
    case 'mappers':
      return t('admin.clients.tab.mappers');
    case 'danger':
      return t('admin.clients.tab.danger');
  }
}

function ClientScreen({
  data,
  view,
}: {
  readonly data: ShownClient;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const kindName = useClientKindName();
  const statusName = useClientStatusName();
  const environmentName = useEnvironmentName();
  const fieldLabel = useClientFieldLabel();
  const signInText = useSignInPolicyText();
  const agentText = useAgentFieldText(
    data.data.tab === 'agent'
      ? agentTypesFor(data.client, data.data.agentTypes)
      : null
  );
  const { client: held, etag } = data;
  const [moved, setMoved] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  // A change the admin API refused at its preview, with the fields it named: focused, so a page
  // scrolled down to its form shows why.
  const [previewRefusal, setPreviewRefusal] = useState<RefusedResult | null>(
    null
  );
  const refusalRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (previewRefusal !== null) refusalRef.current?.focus();
  }, [previewRefusal]);
  const review = useAskedReview(view.csrf, (result: RefusedResult) => {
    if (result.status === 412) setMoved(true);
  });
  const cimd = held.metadataDocument !== null;
  const versioned = etag !== null && !moved;
  const busy = review.open || previewing;
  const locked = busy || !versioned || cimd;
  const path = { realmId: data.realm.id, clientId: held.id };
  const ifMatch = { 'if-match': etag ?? '' };

  /** This page again, on `tab`, saying what was done. */
  const reload = (tab: ClientTab, done?: ClientsDone) =>
    window.location.assign(
      usersHref(view, clientPath(held.id), {
        ...(tab === 'settings' ? {} : { tab }),
        ...(done === undefined ? {} : { done }),
      })
    );

  /** Review `asked`, then load the page again on `tab`, saying `done`. */
  const reviewThenReload = async (
    asked: AskedReview,
    tab: ClientTab,
    done: ClientsDone
  ) => {
    const result = await review.ask(asked);
    if (result.kind === 'done') reload(tab, done);
  };

  /** Ask the admin API what the patch changes and needs, then open its review. */
  const reviewPatch = (tab: ClientTab) => (patch: Record<string, unknown>) => {
    if (Object.keys(patch).length === 0) return false;
    void (async () => {
      setPreviewError(null);
      setPreviewRefusal(null);
      setPreviewing(true);
      const answer = await previewOperation(
        { operation: 'clients.update', request: { path, body: patch } },
        {
          csrf: view.csrf,
          returnTo: `${window.location.pathname}${window.location.search}`,
        }
      ).finally(() => setPreviewing(false));
      if (answer === undefined) {
        setPreviewError(t('admin.step-up.lost'));
        return;
      }
      if (answer.kind === 'signedOut') {
        setPreviewError(t('admin.step-up.signed-out'));
        return;
      }
      if (answer.kind === 'signInAgain') {
        window.location.assign(answer.url);
        return;
      }
      if (answer.kind === 'refused') {
        setPreviewRefusal(answer);
        return;
      }
      // The preview read the client as it is stored now. One another admin changed since this
      // page loaded would take a patch made from the old one: the page says so, and reviews nothing.
      if (answer.preview.etag !== etag) {
        setMoved(true);
        return;
      }
      const preview = clientPreviewOf(answer.preview, signInText, agentText);
      await reviewThenReload(
        {
          heading: t('admin.clients.update.review'),
          note: t('admin.clients.update.effect'),
          change: {
            operation: 'clients.update',
            // The save names the version the page read, which the preview read too.
            request: {
              path,
              headers: { 'if-match': answer.preview.etag },
              body: patch,
            },
            preview,
            labels: Object.fromEntries(
              preview.changes.map((change) => [
                change.path,
                fieldLabel(change.path) ?? change.path,
              ])
            ),
          },
        },
        tab,
        'updated'
      );
    })();
    return true;
  };

  const status = clientStatusOf(held);
  const owner =
    held.developerId !== null
      ? t('admin.clients.owner.developer', { accountId: held.developerId })
      : held.metadataDocument !== null
        ? t('admin.clients.owner.document')
        : held.dynamicallyRegistered
          ? t('admin.clients.owner.self')
          : held.provisionedByOperator
            ? t('admin.clients.owner.operator')
            : t('admin.clients.owner.none');

  return (
    <section aria-labelledby="client-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="client-heading"
        heading={held.name}
        body={t('admin.clients.client.body', { realm: data.realm.name })}
      />
      {data.done === null ? null : <ClientDoneNotice done={data.done} />}
      {cimd ? <CimdNotice document={held.metadataDocument as string} /> : null}
      {moved ? (
        <OutOfDateNotice>
          {t('admin.clients.moved')}{' '}
          <a
            href={usersHref(
              view,
              clientPath(held.id),
              data.tab === 'settings' ? {} : { tab: data.tab }
            )}
          >
            {t('admin.users.moved-action')}
          </a>
        </OutOfDateNotice>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.clients.stale')}</Alert>
      ) : null}
      {previewError === null ? null : (
        <Alert variant="error">{previewError}</Alert>
      )}
      {previewRefusal === null ? null : (
        <div ref={refusalRef} tabIndex={-1} className="outline-none">
          <StepUpOutcome
            result={previewRefusal}
            labelOf={(pointer) =>
              fieldLabel(pointer.slice(1).replaceAll('/', '.'))
            }
          />
        </div>
      )}
      {review.element}
      <section
        aria-labelledby="client-facts-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="client-facts-heading">
          {t('admin.clients.facts')}
        </Heading>
        <KeyValueList
          aria-labelledby="client-facts-heading"
          items={[
            {
              key: 'client_id',
              label: t('admin.clients.fact.client-id'),
              value: held.client_id,
              mono: true,
            },
            {
              key: 'kind',
              label: t('admin.clients.fact.kind'),
              value: kindName(clientKindOf(held)),
            },
            {
              key: 'status',
              label: t('admin.clients.fact.status'),
              value: statusName(status),
            },
            {
              key: 'environment',
              label: t('admin.clients.fact.environment'),
              value: (
                <EffectiveEnvironment
                  environment={held.environment}
                  limits={data.limits}
                />
              ),
            },
            {
              key: 'grants',
              label: t('admin.clients.fact.grants'),
              value: <GrantNames grants={held.grantTypes} />,
            },
            {
              key: 'owner',
              label: t('admin.clients.fact.owner'),
              value: owner,
            },
            {
              key: 'created',
              label: t('admin.clients.fact.created'),
              value: time(held.createdAt),
            },
            {
              key: 'used',
              label: t('admin.clients.fact.used'),
              value:
                held.lastUsedAt === null
                  ? t('admin.clients.never-used')
                  : time(held.lastUsedAt),
            },
          ]}
        />
        <Text className="text-muted-foreground text-sm">
          {t('admin.clients.fact.environments', {
            declared: environmentName(held.environment),
          })}
        </Text>
      </section>
      <nav
        aria-label={t('admin.clients.tabs')}
        className="border-border flex flex-wrap gap-x-4 gap-y-2 border-b pb-2"
      >
        {CLIENT_TABS.map((tab) => (
          <a
            key={tab}
            href={usersHref(
              view,
              clientPath(held.id),
              tab === 'settings' ? {} : { tab }
            )}
            aria-current={tab === data.tab ? 'page' : undefined}
            className={
              tab === data.tab
                ? 'text-foreground font-semibold underline underline-offset-4'
                : 'text-primary-text underline-offset-4 hover:underline'
            }
          >
            {tabName(t, tab)}
          </a>
        ))}
      </nav>
      <section
        aria-label={tabName(t, data.tab)}
        data-tab={data.tab}
        className="flex flex-col gap-4"
      >
        {data.data.tab === 'settings' ? (
          <div className="flex flex-col gap-10">
            <ClientSettingsForm
              client={held}
              limits={data.limits}
              locked={locked}
              onReview={reviewPatch('settings')}
            />
            <ClientSignInForm
              client={held}
              limits={data.limits}
              locked={locked}
              onReview={reviewPatch('settings')}
            />
            {data.data.logo === null ? null : (
              <ClientLogoSection
                csrf={view.csrf}
                realmId={data.realm.id}
                {...(view.selected.id === view.realm.id
                  ? {}
                  : { realmQuery: view.selected.id })}
                clientId={held.id}
                clientName={held.name}
                logo={data.data.logo}
                locked={busy}
              />
            )}
          </div>
        ) : null}
        {data.data.tab === 'access' ? (
          <ClientAccessForm
            client={held}
            grants={data.grants}
            locked={locked}
            onReview={reviewPatch('access')}
          />
        ) : null}
        {data.data.tab === 'agent' ? (
          <ClientAgentForm
            client={held}
            agentTypes={data.data.agentTypes}
            locked={locked}
            onReview={reviewPatch('agent')}
          />
        ) : null}
        {data.data.tab === 'credentials' ? (
          <CredentialsTab
            data={data}
            secrets={data.data.secrets}
            locked={locked}
            onReviewKeys={reviewPatch('credentials')}
            ask={review.ask}
            reload={reload}
            ifMatch={ifMatch}
          />
        ) : null}
        {data.data.tab === 'sessions' ? (
          <SessionsTab
            data={data}
            view={view}
            sessions={data.data.sessions}
            families={data.data.families}
            locked={busy || !versioned}
            ask={review.ask}
            reload={reload}
            ifMatch={ifMatch}
          />
        ) : null}
        {data.data.tab === 'roles' ? (
          <RolesTab
            data={data}
            view={view}
            roles={data.data.roles}
            serviceAccount={data.data.serviceAccount}
            locked={busy}
            onReview={(asked, done) =>
              void reviewThenReload(asked, 'roles', done)
            }
          />
        ) : null}
        {data.data.tab === 'mappers' ? (
          <MappersTab
            panel={data.data.mappers}
            view={view}
            realmId={data.realm.id}
            hrefOf={(done) =>
              usersHref(view, clientPath(held.id), {
                tab: 'mappers',
                ...(done === undefined ? {} : { done }),
              })
            }
          />
        ) : null}
        {data.data.tab === 'danger' ? (
          <DangerTab
            data={data}
            locked={busy || !versioned}
            ifMatch={ifMatch}
            onReview={(asked, done) => {
              if (done === 'deleted') {
                void review.ask(asked).then((result) => {
                  if (result.kind === 'done') {
                    window.location.assign(
                      usersHref(view, '/clients', { done: 'deleted' })
                    );
                  }
                });
                return;
              }
              void reviewThenReload(asked, 'danger', done);
            }}
          />
        ) : null}
      </section>
    </section>
  );
}

type Ask = ReturnType<typeof useAskedReview>['ask'];

/** How the client authenticates, its keys, and its secrets (DEV-04): the panel the portal shows too. */
function CredentialsTab({
  data,
  secrets,
  locked,
  onReviewKeys,
  ask,
  reload,
  ifMatch,
}: {
  readonly data: ShownClient;
  readonly secrets: ClientTabPage<{
    readonly id: string;
    readonly label: string;
    readonly createdAt: string;
    readonly lastUsedAt: string | null;
  }> | null;
  readonly locked: boolean;
  readonly onReviewKeys: (patch: Record<string, unknown>) => boolean;
  readonly ask: Ask;
  readonly reload: (tab: ClientTab, done?: ClientsDone) => void;
  readonly ifMatch: Readonly<Record<string, string>>;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const headingId = useId();
  const { client: held } = data;
  const path = { realmId: data.realm.id, clientId: held.id };
  // What the panel's last change did, which the page says once it loads again.
  const last = useRef<ClientsDone>('secret-added');
  const state: ClientSecretsState =
    secrets === null || secrets.kind === 'shown'
      ? { status: 'ready', secrets: secrets === null ? [] : secrets.items }
      : {
          status: 'error',
          message:
            secrets.kind === 'refused'
              ? t('admin.clients.secrets.refused')
              : t('admin.administration.failed'),
        };
  return (
    <>
      <ClientKeysForm client={held} locked={locked} onReview={onReviewKeys} />
      <section aria-labelledby={headingId} className="flex flex-col gap-3">
        <Heading level={2} id={headingId}>
          {t('admin.clients.secrets.heading')}
        </Heading>
        {secrets === null || !takesSecret(held) ? (
          <Text>{t('admin.clients.secrets.none')}</Text>
        ) : (
          <ClientSecretsPanel
            clientId={held.client_id}
            state={state}
            formatTime={(value) => time(String(value))}
            confirmsRetire={false}
            readOnly={locked}
            onChanged={() => reload('credentials', last.current)}
            add={async (label) => {
              last.current = 'secret-added';
              const result = await ask({
                heading: t('admin.clients.secrets.add-review'),
                note: t('admin.clients.secrets.add-effect'),
                change: describedChange(
                  'clients.secrets.create',
                  {
                    path,
                    headers: ifMatch,
                    ...(label === undefined ? {} : { body: { label } }),
                  },
                  data.security,
                  [
                    {
                      path: 'secrets',
                      label: t('admin.clients.secrets.field'),
                      before:
                        state.status === 'ready' ? state.secrets.length : null,
                      after:
                        state.status === 'ready'
                          ? state.secrets.length + 1
                          : null,
                      direction: 'loosening',
                    },
                  ]
                ),
              });
              if (result.kind === 'left') return { ok: false };
              const value = (
                result.data as { readonly clientSecret?: unknown } | null
              )?.clientSecret;
              return typeof value === 'string'
                ? { ok: true, value: { clientSecret: value } }
                : { ok: false, message: t('admin.clients.create.unread') };
            }}
            retire={async (secret) => {
              last.current = 'secret-retired';
              const result = await ask({
                heading: t('admin.clients.secrets.retire-review'),
                note: t('admin.clients.secrets.retire-effect'),
                change: describedChange(
                  'clients.secrets.delete',
                  { path: { ...path, secretId: secret.id }, headers: ifMatch },
                  data.security,
                  [
                    {
                      path: 'secret',
                      label: t('admin.clients.secrets.field-one'),
                      before: secret.label,
                      after: null,
                      direction: 'tightening',
                    },
                  ]
                ),
              });
              return result.kind === 'left'
                ? { ok: false }
                : { ok: true, value: undefined };
            }}
          />
        )}
      </section>
    </>
  );
}

/** A tab's page as the shared panel takes it. */
function panelList<Item>(
  page: ClientTabPage<Item>,
  refused: string,
  failed: string
): ClientAccessList<Item> {
  if (page.kind === 'shown') {
    return { status: 'ready', items: page.items, nextCursor: page.nextCursor };
  }
  return {
    status: 'error',
    message: page.kind === 'refused' ? refused : failed,
  };
}

/** A write's answer as the shared panel takes it: a 404 ended meanwhile. */
function useWriteOutcome(): (
  result: StepUpResult | undefined
) => ClientAccessOutcome {
  const { t } = useTranslator();
  return (result) => {
    if (result === undefined)
      return { ok: false, message: t('admin.step-up.lost') };
    switch (result.kind) {
      case 'done':
        return { ok: true, value: undefined };
      case 'signedOut':
        return { ok: false, message: t('admin.step-up.signed-out') };
      case 'signInAgain':
        window.location.assign(result.url);
        return { ok: false };
      case 'refused':
        return result.status === 404
          ? {
              ok: false,
              message: t('ui.client-sessions.error.gone'),
              changed: true,
            }
          : {
              ok: false,
              message: t('admin.step-up.refused', { errorCode: result.code }),
            };
      default:
        return { ok: false, message: t('admin.step-up.lost') };
    }
  };
}

/** Who is signed in to the client and its refresh families (DEV-05): the panel the portal shows too. */
function SessionsTab({
  data,
  view,
  sessions,
  families,
  locked,
  ask,
  reload,
  ifMatch,
}: {
  readonly data: ShownClient;
  readonly view: ConsoleView;
  readonly sessions: Extract<
    ShownClient['data'],
    { readonly tab: 'sessions' }
  >['sessions'];
  readonly families: Extract<
    ShownClient['data'],
    { readonly tab: 'sessions' }
  >['families'];
  readonly locked: boolean;
  readonly ask: Ask;
  readonly reload: (tab: ClientTab, done?: ClientsDone) => void;
  readonly ifMatch: Readonly<Record<string, string>>;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const headingId = useId();
  const outcome = useWriteOutcome();
  const { client: held } = data;
  const path = { realmId: data.realm.id, clientId: held.id };
  const last = useRef<ClientsDone | undefined>(undefined);
  const run = async (operation: string, extra: Record<string, string>) => {
    last.current = undefined;
    try {
      return outcome(
        await runSecurityOperation(
          { operation, request: { path: { ...path, ...extra } } },
          {
            csrf: view.csrf,
            returnTo: `${window.location.pathname}${window.location.search}`,
          }
        )
      );
    } catch {
      return outcome(undefined);
    }
  };
  const failed = t('admin.administration.failed');
  const refused = t('admin.clients.sessions.refused');
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading level={2} id={headingId}>
        {t('admin.clients.sessions.heading')}
      </Heading>
      <ClientSessionsPanel
        clientName={held.name}
        clientId={held.client_id}
        sessions={panelList(sessions, refused, failed)}
        families={panelList(families, refused, failed)}
        formatTime={(value) => time(String(value))}
        revokeAllConfirmation="review"
        readOnly={locked}
        onChanged={() => reload('sessions', last.current)}
        onMore={(list, cursor) =>
          window.location.assign(
            usersHref(view, clientPath(held.id), {
              tab: 'sessions',
              [list]: cursor,
            })
          )
        }
        endSession={(session) =>
          run('clients.sessions.delete', { sessionId: session.sessionId })
        }
        revokeFamily={(family) =>
          run('clients.refreshFamilies.delete', { familyId: family.familyId })
        }
        revokeAll={async () => {
          last.current = 'access-revoked';
          const result = await ask({
            heading: t('admin.clients.sessions.all-review'),
            note: t('admin.clients.sessions.all-effect'),
            change: describedChange(
              'clients.sessions.revokeAll',
              { path, headers: ifMatch },
              data.security,
              [
                {
                  path: 'access',
                  label: t('admin.clients.sessions.all-field'),
                  before: t('admin.clients.sessions.all-before'),
                  after: t('admin.clients.sessions.all-after'),
                  direction: 'tightening',
                },
              ]
            ),
          });
          if (result.kind === 'left') return { ok: false };
          const revoked = result.data as {
            readonly revokedRefreshTokens?: unknown;
            readonly endedSessions?: unknown;
          } | null;
          return {
            ok: true,
            value: {
              revokedRefreshTokens:
                typeof revoked?.revokedRefreshTokens === 'number'
                  ? revoked.revokedRefreshTokens
                  : 0,
              endedSessions:
                typeof revoked?.endedSessions === 'number'
                  ? revoked.endedSessions
                  : 0,
            },
          };
        }}
      />
    </section>
  );
}

/** Whether the realm's file names the client, so it may hold client roles: one the operator manages. */
function managedByOperator(held: AdminSchemas.AdminClient): boolean {
  return (
    held.provisionedByOperator &&
    held.developerId === null &&
    !held.dynamicallyRegistered &&
    held.metadataDocument === null
  );
}

/**
 * The client's roles, a new one for a client the operator manages (ADM-13), and the roles its
 * service account holds (#1511).
 */
function RolesTab({
  data,
  view,
  roles,
  serviceAccount,
  locked,
  onReview,
}: {
  readonly data: ShownClient;
  readonly view: ConsoleView;
  readonly roles: ClientTabPage<AdminSchemas.AdminRealmRole>;
  readonly serviceAccount: ServiceAccountRoles;
  readonly locked: boolean;
  readonly onReview: (
    asked: AskedReview,
    done: 'role-created' | 'service-role-assigned' | 'service-role-removed'
  ) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const formId = useId();
  const { client: held } = data;
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [missing, setMissing] = useState(false);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (name.trim() === '') {
      setMissing(true);
      return;
    }
    setMissing(false);
    const body = {
      name: name.trim(),
      ...(description.trim() === '' ? {} : { description: description.trim() }),
      client_id: held.client_id,
    };
    onReview(
      {
        heading: t('admin.clients.roles.review'),
        note: t('admin.clients.roles.effect'),
        change: describedChange(
          'roles.create',
          { path: { realmId: data.realm.id }, body },
          data.security,
          [
            {
              path: 'name',
              label: t('admin.clients.roles.name'),
              before: null,
              after: body.name,
              direction: 'neutral',
            },
            {
              path: 'client_id',
              label: t('admin.clients.fact.client-id'),
              before: null,
              after: held.client_id,
              direction: 'neutral',
            },
          ]
        ),
      },
      'role-created'
    );
  };
  return (
    <div className="flex flex-col gap-10">
      <section aria-labelledby={headingId} className="flex flex-col gap-4">
        <Heading level={2} id={headingId}>
          {t('admin.clients.roles.heading')}
        </Heading>
        <Text>{t('admin.clients.roles.body')}</Text>
        {roles.kind !== 'shown' ? (
          <ListFailureNotice
            failure={roles}
            refused={t('admin.clients.roles.refused')}
          />
        ) : roles.items.length === 0 ? (
          <Text>{t('admin.clients.roles.none')}</Text>
        ) : (
          <ul aria-labelledby={headingId} className="divide-border divide-y">
            {roles.items.map((role) => (
              <li key={role.id} className="flex flex-col gap-0.5 py-2">
                <Link
                  href={usersHref(
                    view,
                    `/roles/${encodeURIComponent(role.id)}`
                  )}
                >
                  {role.name}
                </Link>
                {role.description === null ? null : (
                  <span className="text-muted-foreground text-sm wrap-anywhere">
                    {role.description}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        {managedByOperator(held) ? (
          <form
            aria-labelledby={`${formId}-heading`}
            noValidate
            onSubmit={submit}
            className="flex flex-col gap-3"
          >
            <Heading level={3} id={`${formId}-heading`}>
              {t('admin.clients.roles.new')}
            </Heading>
            {missing ? (
              <Alert variant="error">
                {t('admin.clients.problem.required')}
              </Alert>
            ) : null}
            <div className="flex flex-col gap-1">
              <Label htmlFor={`${formId}-name`}>
                {t('admin.clients.roles.name')}
              </Label>
              <Input
                id={`${formId}-name`}
                value={name}
                onChange={(event) => setName(event.target.value)}
                disabled={locked}
                className="sm:max-w-96"
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor={`${formId}-description`}>
                {t('admin.clients.roles.description')}
              </Label>
              <Input
                id={`${formId}-description`}
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                disabled={locked}
                className="sm:max-w-96"
              />
            </div>
            <div>
              <Button type="submit" disabled={locked}>
                {t('admin.clients.review')}
              </Button>
            </div>
          </form>
        ) : (
          <Text className="text-muted-foreground text-sm">
            {t('admin.clients.roles.not-managed')}
          </Text>
        )}
      </section>
      <ServiceAccountRolesSection
        client={held}
        realmId={data.realm.id}
        data={serviceAccount}
        security={data.security}
        href={(path) => usersHref(view, path)}
        locked={locked}
        onReview={onReview}
      />
    </div>
  );
}

/** Suspending, enabling and deleting the client. */
function DangerTab({
  data,
  locked,
  ifMatch,
  onReview,
}: {
  readonly data: ShownClient;
  readonly locked: boolean;
  readonly ifMatch: Readonly<Record<string, string>>;
  readonly onReview: (asked: AskedReview, done: ClientsDone) => void;
}) {
  const { t } = useTranslator();
  const statusName = useClientStatusName();
  const headingId = useId();
  const { client: held } = data;
  const [confirming, setConfirming] = useState(false);
  const path = { realmId: data.realm.id, clientId: held.id };
  const status = clientStatusOf(held);
  const cimd = held.metadataDocument !== null;
  const suspend = () =>
    onReview(
      {
        heading: t('admin.clients.suspend.review'),
        note: t('admin.clients.suspend.effect'),
        change: describedChange(
          'clients.disable',
          { path, headers: ifMatch },
          data.security,
          [
            {
              path: 'status',
              label: t('admin.clients.fact.status'),
              before: statusName(status),
              after: statusName('suspended'),
              direction: 'tightening',
            },
          ]
        ),
      },
      'disabled'
    );
  const enable = () =>
    onReview(
      {
        heading: t('admin.clients.enable.review'),
        note: t('admin.clients.enable.effect'),
        change: describedChange(
          'clients.enable',
          { path, headers: ifMatch },
          data.security,
          [
            {
              path: 'status',
              label: t('admin.clients.fact.status'),
              before: statusName(status),
              after: statusName('enabled'),
              direction: 'loosening',
            },
          ]
        ),
      },
      'enabled'
    );
  const remove = () => {
    setConfirming(false);
    onReview(
      {
        heading: t('admin.clients.delete.review'),
        note: t('admin.clients.delete.body'),
        change: describedChange(
          'clients.delete',
          { path, headers: ifMatch },
          data.security,
          [
            {
              path: 'client_id',
              label: t('admin.clients.fact.client-id'),
              before: held.client_id,
              after: null,
              direction: 'tightening',
            },
          ]
        ),
      },
      'deleted'
    );
  };
  // A suspension is the operator's; the owner's switch is the developer's own, which enabling
  // turns on only for a client no developer owns.
  const suspendable = !held.suspended;
  const enableable =
    held.suspended || (!held.enabled && held.developerId === null);
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-6">
      <Heading level={2} id={headingId}>
        {t('admin.clients.danger.heading')}
      </Heading>
      {suspendable ? (
        <div className="flex flex-col gap-2">
          <Heading level={3}>{t('admin.clients.suspend.heading')}</Heading>
          <Text>{t('admin.clients.suspend.body')}</Text>
          <div>
            <Button
              type="button"
              variant="destructive"
              disabled={locked}
              onClick={suspend}
            >
              {t('admin.clients.suspend.open')}
            </Button>
          </div>
        </div>
      ) : null}
      {enableable ? (
        <div className="flex flex-col gap-2">
          <Heading level={3}>{t('admin.clients.enable.heading')}</Heading>
          <Text>{t('admin.clients.enable.body')}</Text>
          <div>
            <Button type="button" disabled={locked} onClick={enable}>
              {t('admin.clients.enable.open')}
            </Button>
          </div>
        </div>
      ) : null}
      <div className="flex flex-col gap-2">
        <Heading level={3}>{t('admin.clients.delete.heading')}</Heading>
        <Text>
          {cimd
            ? t('admin.clients.delete.cimd')
            : t('admin.clients.delete.body')}
        </Text>
        {cimd ? null : (
          <div>
            <Button
              type="button"
              variant="destructive"
              disabled={locked}
              onClick={() => setConfirming(true)}
            >
              {t('admin.clients.delete.open')}
            </Button>
          </div>
        )}
      </div>
      {confirming ? (
        <ConfirmDialog
          title={t('admin.clients.delete.confirm-title', {
            clientId: held.client_id,
          })}
          phrase={held.client_id}
          confirmLabel={t('admin.clients.delete.confirm')}
          onConfirm={remove}
          onCancel={() => setConfirming(false)}
        >
          <p>{t('admin.clients.delete.body')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function ClientDoneNotice({
  done,
}: {
  readonly done: Exclude<ClientsDone, 'deleted'>;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'created':
      return <ChangeOutcome>{t('admin.clients.done.created')}</ChangeOutcome>;
    case 'updated':
      return <ChangeOutcome>{t('admin.clients.done.updated')}</ChangeOutcome>;
    case 'enabled':
      return <ChangeOutcome>{t('admin.clients.done.enabled')}</ChangeOutcome>;
    case 'disabled':
      return <ChangeOutcome>{t('admin.clients.done.disabled')}</ChangeOutcome>;
    case 'secret-added':
      return (
        <ChangeOutcome>{t('admin.clients.done.secret-added')}</ChangeOutcome>
      );
    case 'secret-retired':
      return (
        <ChangeOutcome>{t('admin.clients.done.secret-retired')}</ChangeOutcome>
      );
    case 'access-revoked':
      return (
        <ChangeOutcome>{t('admin.clients.done.access-revoked')}</ChangeOutcome>
      );
    case 'role-created':
      return (
        <ChangeOutcome>{t('admin.clients.done.role-created')}</ChangeOutcome>
      );
    case 'service-role-assigned':
      return (
        <ChangeOutcome>
          {t('admin.clients.done.service-role-assigned')}
        </ChangeOutcome>
      );
    case 'service-role-removed':
      return (
        <ChangeOutcome>
          {t('admin.clients.done.service-role-removed')}
        </ChangeOutcome>
      );
  }
}

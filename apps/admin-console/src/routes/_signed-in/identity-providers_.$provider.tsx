import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  CopyField,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useState } from 'react';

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
  type AskedReview,
  useAskedReview,
} from '../../components/client-review';
import { httpsHref } from '../../components/clients';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  draftOf,
  patchOf,
  type ProviderDraft,
  sendsSecret,
} from '../../components/identity-provider-draft';
import {
  changedLines,
  NoRedirectUri,
  ProviderForm,
  providerPath,
  ProvidersNavigation,
  useAuthMethodName,
  useIconChoiceText,
  useIconText,
  useProviderLines,
  useProviderState,
  useSealSecret,
  useYesNo,
} from '../../components/identity-providers';
import { ProviderTest } from '../../components/provider-test';
import { ProviderMappersTab } from '../../components/upstream-mappers';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  type IdentityProviderDone,
  type IdentityProviderView,
  loadIdentityProvider,
  PROVIDER_TABS,
  type ProviderTab,
} from '../../server/identity-providers';
import { useConsoleView } from '../_signed-in';

const identityProvider = createServerOnlyFn(loadIdentityProvider);

/**
 * An identity provider's page, `/identity-providers/<type>` (#714, ADR-020
 * §3): its facts, with the redirect URI to register at the provider, ready to
 * copy, and how many accounts are linked to it; on the settings tab its form,
 * its test, its switch and its deletion behind a typed confirmation; on the
 * mappers tab the claims it sends that become attributes of its accounts
 * (`?tab=mappers`). A plugin's page has its display settings alone: its
 * config is the plugin's own.
 *
 * Every change is a security operation, shown as a diff first and run with
 * the admin's passkey, and names the version the page read (`If-Match`), so a
 * change made since is refused, never overwritten. The client secret is
 * never shown.
 */
export const Route = createFileRoute(
  '/_signed-in/identity-providers_/$provider'
)({
  loader: ({ params }) => identityProvider(params.provider),
  shouldReload: false,
  head: ({ matches, loaderData }) => {
    const translator = headTranslator(matches);
    const tab =
      loaderData?.kind === 'shown'
        ? tabName(translator.t, loaderData.tab)
        : undefined;
    const title = pageTitle(
      translator,
      translator.t('admin.providers.provider.title'),
      tab
    );
    return { meta: [{ title }] };
  },
  component: IdentityProviderPage,
});

function IdentityProviderPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="identity-providers">
      <div className="flex flex-col gap-6">
        <ProvidersNavigation view={view} />
        {data.kind === 'shown' ? (
          <IdentityProviderScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="provider-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="provider-heading"
              heading={t('admin.providers.not-found.heading')}
              body={t('admin.providers.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="provider-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="provider-heading">
              {t('admin.providers.provider.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.providers.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownProvider = Extract<IdentityProviderView, { readonly kind: 'shown' }>;

/**
 * A tab's name, on the tab and in the page's title. It takes `t` and is no
 * hook, since a route's `head` runs outside the page's components. Each key is
 * written out, so the catalog check reads it.
 */
function tabName(t: Translator['t'], tab: ProviderTab): string {
  switch (tab) {
    case 'settings':
      return t('admin.providers.tab.settings');
    case 'mappers':
      return t('admin.providers.tab.mappers');
  }
}

function IdentityProviderScreen({
  data,
  view,
}: {
  readonly data: ShownProvider;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const { provider: held, realm } = data;
  return (
    <section aria-labelledby="provider-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="provider-heading"
        heading={held.displayName}
        className="wrap-anywhere"
        body={
          held.kind === 'oidc'
            ? t('admin.providers.provider.body', { realm: realm.name })
            : t('admin.providers.provider.plugin-body', { realm: realm.name })
        }
      />
      {data.done === null ? null : <ProviderDoneNotice done={data.done} />}
      <ProviderDetails held={held} view={view} />
      <nav
        aria-label={t('admin.providers.tabs')}
        className="border-border flex flex-wrap gap-x-4 gap-y-2 border-b pb-2"
      >
        {PROVIDER_TABS.map((tab) => (
          <a
            key={tab}
            href={usersHref(
              view,
              providerPath(held.provider),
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
        className="flex flex-col gap-6"
      >
        {data.tab === 'settings' ? (
          <ProviderSettings data={data} view={view} />
        ) : null}
        {data.tab === 'mappers' && data.mappers !== null ? (
          <ProviderMappersTab
            panel={data.mappers}
            view={view}
            realmId={realm.id}
            provider={held.provider}
            security={data.security}
            hrefOf={(done) =>
              usersHref(view, providerPath(held.provider), {
                tab: 'mappers',
                ...(done === undefined ? {} : { done }),
              })
            }
          />
        ) : null}
      </section>
    </section>
  );
}

/** The provider's facts, and the redirect URI to register at it. */
function ProviderDetails({
  held,
  view,
}: {
  readonly held: AdminSchemas.AdminUpstreamProviderDetail;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const state = useProviderState();
  const iconText = useIconText();
  const yesNo = useYesNo();
  const methodName = useAuthMethodName();
  const { oidc, icon } = held;
  const iconHref = icon?.kind === 'uploaded' ? httpsHref(icon.url) : undefined;
  return (
    <section
      aria-labelledby="provider-details-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="provider-details-heading">
        {t('admin.providers.details')}
      </Heading>
      <KeyValueList
        aria-labelledby="provider-details-heading"
        items={[
          {
            key: 'type',
            label: t('admin.providers.field.type'),
            value: held.provider,
            mono: true,
          },
          {
            key: 'kind',
            label: t('admin.providers.field.kind'),
            value:
              held.kind === 'oidc'
                ? t('admin.providers.kind.oidc')
                : t('admin.providers.kind.plugin'),
          },
          {
            key: 'state',
            label: t('admin.providers.field.state'),
            value: state(held),
          },
          ...(held.plugin === null
            ? []
            : [
                {
                  key: 'plugin',
                  label: t('admin.providers.field.plugin'),
                  value: held.plugin,
                  mono: true,
                },
              ]),
          ...(oidc === null
            ? []
            : [
                {
                  key: 'issuer',
                  label: t('admin.providers.field.issuer'),
                  value: <span className="wrap-anywhere">{oidc.issuer}</span>,
                  mono: true,
                },
                {
                  key: 'method',
                  label: t('admin.providers.field.method'),
                  value: methodName(oidc.token_endpoint_auth_method),
                },
                ...(sendsSecret(oidc.token_endpoint_auth_method)
                  ? [
                      {
                        key: 'secret',
                        label: t('admin.providers.field.secret'),
                        value: oidc.clientSecretSet,
                        secret: true,
                      },
                    ]
                  : []),
              ]),
          {
            key: 'linked',
            label: t('admin.providers.field.linked'),
            value: t('admin.providers.linked', {
              count: held.linkedCredentials,
            }),
          },
          {
            key: 'marksVerified',
            label: t('admin.providers.field.marks-verified'),
            value: yesNo(held.marksVerified),
          },
          {
            key: 'icon',
            label: t('admin.providers.field.icon'),
            value:
              iconHref === undefined ? (
                iconText(icon)
              ) : (
                <Link href={iconHref} target="_blank">
                  {iconText(icon)}
                </Link>
              ),
          },
          {
            key: 'created',
            label: t('admin.providers.field.created'),
            value: time(held.createdAt),
          },
          {
            key: 'updated',
            label: t('admin.providers.field.updated'),
            value: time(held.updatedAt),
          },
        ]}
      />
      {oidc !== null &&
      sendsSecret(oidc.token_endpoint_auth_method) &&
      !oidc.clientSecretSet ? (
        <Alert variant="warning">{t('admin.providers.secret-missing')}</Alert>
      ) : null}
      {oidc?.token_endpoint_auth_method === 'private_key_jwt' ? (
        <Alert variant="warning">{t('admin.providers.jwt-key')}</Alert>
      ) : null}
      {held.redirectUri === null ? (
        view.selected.issuer === null ? (
          <NoRedirectUri />
        ) : (
          <Text className="text-muted-foreground text-sm">
            {t('admin.providers.redirect-uri.plugin')}
          </Text>
        )
      ) : (
        <div data-redirect-uri className="flex flex-col gap-2">
          <CopyField
            label={t('admin.providers.redirect-uri.label')}
            value={held.redirectUri}
          />
          <Text className="text-muted-foreground text-sm">
            {t('admin.providers.redirect-uri.help')}
          </Text>
        </div>
      )}
    </section>
  );
}

/** The settings tab: the form, the test, the switch and the deletion, one change at a time. */
function ProviderSettings({
  data,
  view,
}: {
  readonly data: ShownProvider;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const { provider: held, etag, realm, security } = data;
  const linesOf = useProviderLines();
  const iconText = useIconText();
  const choiceText = useIconChoiceText();
  const yesNo = useYesNo();
  const seal = useSealSecret(view.csrf);
  const [gone, setGone] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [sealing, setSealing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const review = useAskedReview(view.csrf, (result: RefusedResult) => {
    // Another admin changed or removed the provider since the page read it.
    if (result.status === 412 || result.status === 404) setGone(true);
  });
  const locked = review.open || sealing || gone || etag === null;
  const path = { realmId: realm.id, provider: held.provider };
  const headers = { 'if-match': etag ?? '' };

  /** Review `asked`, then load the page `href` names. */
  const reviewThen = (asked: AskedReview, href: string) => {
    void review.ask(asked).then((result) => {
      if (result.kind === 'done') window.location.assign(href);
    });
  };
  const pageHref = (done: IdentityProviderDone) =>
    usersHref(view, providerPath(held.provider), { done });

  const reviewUpdate = async (
    draft: ProviderDraft,
    change: ReturnType<typeof patchOf>
  ) => {
    setError(null);
    let patch = change.patch;
    if (change.needsSeal) {
      setSealing(true);
      const result = await seal(draft.secret, {
        realmId: realm.id,
        operation: 'upstreamProviders.update',
        provider: held.provider,
      });
      setSealing(false);
      if ('failed' in result) {
        setError(result.failed);
        return;
      }
      patch = { ...patch, clientSecret: { sealed: result.sealed } };
    }
    const secretText = (set: boolean) =>
      set ? t('admin.providers.secret.set') : t('admin.providers.secret.none');
    const secretSet = held.oidc?.clientSecretSet === true;
    const stored = draftOf(held);
    const generic = held.kind === 'oidc';
    const fields = changedLines(
      held.kind === 'oidc' && held.oidc === null
        ? // Settings nobody can read: the diff shows what replaces them.
          linesOf({
            draft: stored,
            oidc: false,
            icon: iconText(held.icon),
            secret: '',
            enabled: false,
          })
        : linesOf({
            draft: stored,
            oidc: generic,
            icon: iconText(held.icon),
            secret: secretText(secretSet),
            enabled: false,
          }),
      linesOf({
        draft,
        oidc: generic,
        icon: choiceText(draft.icon, held.icon),
        // The server deletes a secret the new method does not send.
        secret: change.needsSeal
          ? t('admin.providers.secret.new')
          : secretText(secretSet && sendsSecret(draft.method)),
        enabled: false,
      }),
      draft
    );
    reviewThen(
      {
        heading: t('admin.providers.update.review', {
          provider: held.displayName,
        }),
        note: change.unlinks
          ? t('admin.providers.unlink.body', { count: held.linkedCredentials })
          : t('admin.providers.update.effect'),
        change: describedChange(
          'upstreamProviders.update',
          { path, headers, body: patch },
          security,
          [
            ...(change.unlinks
              ? [
                  {
                    path: 'unlinkCredentials',
                    label: t('admin.providers.field.linked'),
                    before: t('admin.providers.linked', {
                      count: held.linkedCredentials,
                    }),
                    after: t('admin.providers.linked', { count: 0 }),
                    direction: 'neutral' as const,
                  },
                ]
              : []),
            ...fields,
          ]
        ),
      },
      pageHref('updated')
    );
  };

  const reviewSwitch = () => {
    const on = !held.enabled;
    reviewThen(
      {
        heading: on
          ? t('admin.providers.enable.review', { provider: held.displayName })
          : t('admin.providers.disable.review', { provider: held.displayName }),
        note: on
          ? t('admin.providers.enable.effect')
          : t('admin.providers.disable.effect'),
        change: describedChange(
          on ? 'upstreamProviders.enable' : 'upstreamProviders.disable',
          { path, headers },
          security,
          [
            {
              path: 'enabled',
              label: t('admin.providers.field.enabled'),
              before: yesNo(held.enabled),
              after: yesNo(on),
              direction: on ? 'loosening' : 'tightening',
            },
          ]
        ),
      },
      pageHref(on ? 'enabled' : 'disabled')
    );
  };

  const reviewDelete = () => {
    setConfirming(false);
    reviewThen(
      {
        heading: t('admin.providers.delete.review', {
          provider: held.displayName,
        }),
        note: t('admin.providers.delete.effect', {
          count: held.linkedCredentials,
        }),
        change: describedChange(
          'upstreamProviders.delete',
          { path, headers },
          security,
          [
            {
              path: 'provider',
              label: t('admin.providers.field.type'),
              before: held.provider,
              after: null,
              direction: 'tightening',
            },
            ...(held.linkedCredentials === 0
              ? []
              : [
                  {
                    path: 'linkedCredentials',
                    label: t('admin.providers.field.linked'),
                    before: t('admin.providers.linked', {
                      count: held.linkedCredentials,
                    }),
                    after: null,
                    direction: 'neutral' as const,
                  },
                ]),
          ]
        ),
      },
      usersHref(view, '/identity-providers', { done: 'deleted' })
    );
  };

  return (
    <>
      {gone ? (
        <OutOfDateNotice>
          {t('admin.providers.moved')}{' '}
          <a href={usersHref(view, providerPath(held.provider))}>
            {t('admin.users.moved-action')}
          </a>
        </OutOfDateNotice>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.providers.stale')}</Alert>
      ) : null}
      {error === null ? null : <Alert variant="error">{error}</Alert>}
      {review.element}
      <ProviderForm
        subject={{ kind: 'stored', provider: held }}
        initial={draftOf(held)}
        locked={locked}
        onReview={(draft) => {
          const change = patchOf(held, draft);
          if (Object.keys(change.patch).length === 0 && !change.needsSeal)
            return false;
          void reviewUpdate(draft, change);
          return true;
        }}
      />
      {held.kind === 'oidc' ? (
        <ProviderTest view={view} realmId={realm.id} provider={held.provider} />
      ) : (
        <Text data-plugin-config>
          {t('admin.providers.plugins.config', {
            plugin: held.plugin ?? held.provider,
          })}
        </Text>
      )}
      <section
        aria-labelledby="provider-switch-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="provider-switch-heading">
          {t('admin.providers.switch.heading')}
        </Heading>
        <Text>
          {held.enabled
            ? t('admin.providers.disable.effect')
            : t('admin.providers.enable.effect')}
        </Text>
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={locked}
            onClick={reviewSwitch}
          >
            {held.enabled
              ? t('admin.providers.disable.open')
              : t('admin.providers.enable.open')}
          </Button>
        </div>
      </section>
      <section
        aria-labelledby="provider-delete-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="provider-delete-heading">
          {t('admin.providers.delete.heading')}
        </Heading>
        <Text>
          {t('admin.providers.delete.effect', {
            count: held.linkedCredentials,
          })}
        </Text>
        <div>
          <Button
            type="button"
            variant="destructive"
            disabled={locked}
            onClick={() => setConfirming(true)}
          >
            {t('admin.providers.delete.open')}
          </Button>
        </div>
      </section>
      {confirming ? (
        <ConfirmDialog
          title={t('admin.providers.delete.confirm-title', {
            provider: held.displayName,
          })}
          phrase={held.provider}
          confirmLabel={t('admin.providers.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p>
            {t('admin.providers.delete.effect', {
              count: held.linkedCredentials,
            })}
          </p>
        </ConfirmDialog>
      ) : null}
    </>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function ProviderDoneNotice({ done }: { readonly done: IdentityProviderDone }) {
  const { t } = useTranslator();
  switch (done) {
    case 'created':
      return <ChangeOutcome>{t('admin.providers.done.created')}</ChangeOutcome>;
    case 'updated':
      return <ChangeOutcome>{t('admin.providers.done.updated')}</ChangeOutcome>;
    case 'enabled':
      return <ChangeOutcome>{t('admin.providers.done.enabled')}</ChangeOutcome>;
    case 'disabled':
      return (
        <ChangeOutcome>{t('admin.providers.done.disabled')}</ChangeOutcome>
      );
    case 'mapper-created':
      return <ChangeOutcome>{t('admin.mappers.done.created')}</ChangeOutcome>;
    case 'mapper-updated':
      return <ChangeOutcome>{t('admin.mappers.done.updated')}</ChangeOutcome>;
    case 'mapper-deleted':
      return <ChangeOutcome>{t('admin.mappers.done.deleted')}</ChangeOutcome>;
  }
}

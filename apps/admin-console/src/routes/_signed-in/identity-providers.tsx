import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  buttonVariants,
  Heading,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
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
} from '../../components/administration';
import { useAskedReview } from '../../components/client-review';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  providerPath,
  PROVIDERS_DOCS,
  useProviderState,
} from '../../components/identity-providers';
import { SdkEmptyState } from '../../components/sdk-empty-state';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  type IdentityProvidersView,
  type InstalledPlugin,
  loadIdentityProviders,
} from '../../server/identity-providers';
import { useConsoleView } from '../_signed-in';

const identityProviders = createServerOnlyFn(loadIdentityProviders);

/** The screen whose empty state the list shows. */
const EMPTY_STATE = 'UPS-07';

/**
 * The identity providers of the realm, `/identity-providers` (#714, ADR-020
 * §3): the generic OpenID Connect providers an admin added and the plugins
 * the realm configured, in the order the sign-in page offers them. Up and
 * Down move one in the list; the new order is one change, reviewed and
 * approved like any other. An empty list says what to do next, with the SDK
 * code of the first provider. Under it are the AuthMethod plugins the
 * deployment installed, each with where it stands in this realm.
 */
export const Route = createFileRoute('/_signed-in/identity-providers')({
  loader: () => identityProviders(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.providers.title')) },
      ],
    };
  },
  component: IdentityProvidersPage,
});

function IdentityProvidersPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="identity-providers">
      <section
        aria-labelledby="identity-providers-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="identity-providers-heading"
          heading={t('admin.providers.heading')}
          body={t('admin.providers.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <IdentityProvidersScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.providers.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownProviders = Extract<
  IdentityProvidersView,
  { readonly kind: 'shown' }
>;

function IdentityProvidersScreen({
  data,
  view,
}: {
  readonly data: ShownProviders;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  return (
    <>
      {data.done === 'deleted' ? (
        <ChangeOutcome>{t('admin.providers.done.deleted')}</ChangeOutcome>
      ) : data.done === 'reordered' ? (
        <ChangeOutcome>{t('admin.providers.done.reordered')}</ChangeOutcome>
      ) : null}
      <p className="flex flex-wrap items-center gap-4">
        <a
          href={usersHref(view, '/identity-providers/new')}
          className={buttonVariants({ variant: 'default' })}
        >
          {t('admin.providers.add')}
        </a>
        <Link href={PROVIDERS_DOCS}>{t('admin.providers.docs')}</Link>
      </p>
      {data.providers.length === 0 ? (
        <SdkEmptyState
          screen={EMPTY_STATE}
          values={{
            ...(data.realm.issuer === null
              ? {}
              : { issuer: data.realm.issuer }),
            realmId: data.realm.id,
          }}
        />
      ) : (
        <ProviderOrder data={data} view={view} />
      )}
      <InstalledPlugins data={data} view={view} />
    </>
  );
}

/** `list` with the entry at `from` moved to `to`. */
function moved<T>(list: readonly T[], from: number, to: number): T[] {
  const next = [...list];
  const [entry] = next.splice(from, 1);
  if (entry !== undefined) next.splice(to, 0, entry);
  return next;
}

/** The providers in their order, each with its place, and the control that changes it. */
function ProviderOrder({
  data,
  view,
}: {
  readonly data: ShownProviders;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const state = useProviderState();
  const { providers, etag } = data;
  const [order, setOrder] =
    useState<readonly AdminSchemas.AdminUpstreamProvider[]>(providers);
  const [announced, setAnnounced] = useState('');
  const [stale, setStale] = useState(false);
  const review = useAskedReview(view.csrf, (result: RefusedResult) => {
    // Another admin added, removed or moved a provider since the page read them.
    if (result.status === 412 || result.status === 422) setStale(true);
  });
  const movable = providers.length > 1 && !data.more;
  const locked = review.open || stale || etag === null;
  const changed = order.some(
    (entry, index) => entry.provider !== providers[index]?.provider
  );
  /** The order as a diff shows it: a numbered name a line. */
  const lines = (list: readonly AdminSchemas.AdminUpstreamProvider[]) =>
    list.map((entry, index) =>
      t('admin.providers.order.line', {
        count: index + 1,
        provider: entry.displayName,
        type: entry.provider,
      })
    );

  const move = (from: number, to: number) => {
    const entry = order[from];
    if (entry === undefined) return;
    setOrder(moved(order, from, to));
    setAnnounced(
      t('admin.providers.order.moved', {
        provider: entry.displayName,
        count: to + 1,
      })
    );
  };

  const reviewOrder = () => {
    void review
      .ask({
        heading: t('admin.providers.order.review'),
        note: t('admin.providers.order.effect'),
        change: describedChange(
          'upstreamProviders.reorder',
          {
            path: { realmId: data.realm.id },
            headers: { 'if-match': etag ?? '' },
            body: { providers: order.map((entry) => entry.provider) },
          },
          data.security,
          [
            {
              path: 'order',
              label: t('admin.providers.field.order'),
              before: lines(providers),
              after: lines(order),
              direction: 'neutral',
            },
          ]
        ),
      })
      .then((result) => {
        if (result.kind === 'done') {
          window.location.assign(
            usersHref(view, '/identity-providers', { done: 'reordered' })
          );
        }
      });
  };

  return (
    <section
      aria-labelledby="provider-list-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="provider-list-heading">
        {t('admin.providers.list.heading')}
      </Heading>
      {movable ? <Text>{t('admin.providers.order.help')}</Text> : null}
      {data.more ? <Text>{t('admin.providers.more')}</Text> : null}
      {stale ? (
        <OutOfDateNotice>
          {t('admin.providers.order.stale')}{' '}
          <a href={usersHref(view, '/identity-providers')}>
            {t('admin.users.moved-action')}
          </a>
        </OutOfDateNotice>
      ) : null}
      {review.element}
      <ol
        aria-labelledby="provider-list-heading"
        className="divide-border divide-y"
      >
        {order.map((provider, index) => (
          <li
            key={provider.provider}
            data-provider={provider.provider}
            data-enabled={String(provider.enabled)}
            className="flex flex-col gap-2 py-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
          >
            <div className="flex min-w-0 flex-col gap-0.5">
              <Link
                href={usersHref(view, providerPath(provider.provider))}
                className="font-medium wrap-anywhere"
              >
                {provider.displayName}
              </Link>
              <code className="text-muted-foreground font-mono text-xs wrap-anywhere">
                {provider.oidc?.issuer ?? provider.provider}
              </code>
              <span className="text-muted-foreground text-sm">
                {provider.kind === 'oidc'
                  ? t('admin.providers.kind.oidc')
                  : t('admin.providers.kind.plugin')}
                {' · '}
                {state(provider)}
              </span>
            </div>
            {movable ? (
              <div className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={locked || index === 0}
                  onClick={() => move(index, index - 1)}
                  aria-label={t('admin.providers.order.up-label', {
                    provider: provider.displayName,
                  })}
                >
                  {t('admin.providers.order.up')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={locked || index === order.length - 1}
                  onClick={() => move(index, index + 1)}
                  aria-label={t('admin.providers.order.down-label', {
                    provider: provider.displayName,
                  })}
                >
                  {t('admin.providers.order.down')}
                </Button>
              </div>
            ) : null}
          </li>
        ))}
      </ol>
      <p role="status" className="sr-only">
        {announced}
      </p>
      {movable ? (
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            disabled={locked || !changed}
            onClick={reviewOrder}
          >
            {t('admin.providers.order.open')}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={locked || !changed}
            onClick={() => {
              setOrder(providers);
              setAnnounced(t('admin.providers.order.reset-done'));
            }}
          >
            {t('admin.providers.order.reset')}
          </Button>
        </div>
      ) : null}
    </section>
  );
}

/**
 * The AuthMethod plugins the deployment installed (`plugins.list`): what each is and where it
 * stands in the realm. One the realm configured is a provider of the list above, whose page turns
 * it on and off; one it never configured gets its config through the admin API.
 */
function InstalledPlugins({
  data,
  view,
}: {
  readonly data: ShownProviders;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const { plugins, providers } = data;
  return (
    <section
      aria-labelledby="plugins-heading"
      className="flex flex-col gap-3"
      data-plugins
    >
      <Heading level={2} id="plugins-heading">
        {t('admin.providers.plugins.heading')}
      </Heading>
      <Text>{t('admin.providers.plugins.body')}</Text>
      {plugins === null ? (
        <Alert variant="info">{t('admin.providers.plugins.refused')}</Alert>
      ) : plugins.length === 0 ? (
        <Text data-plugins-empty>{t('admin.providers.plugins.none')}</Text>
      ) : (
        <ul
          aria-labelledby="plugins-heading"
          className="divide-border divide-y"
        >
          {plugins.map((plugin) => {
            const provider = providers.find(
              (entry) => entry.plugin === plugin.name
            );
            return (
              <li
                key={plugin.name}
                data-plugin={plugin.name}
                className="flex flex-col gap-1 py-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
              >
                <div className="flex min-w-0 flex-col gap-0.5">
                  <span className="font-medium wrap-anywhere">
                    {provider === undefined ? (
                      plugin.displayName
                    ) : (
                      <Link
                        href={usersHref(view, providerPath(provider.provider))}
                      >
                        {plugin.displayName}
                      </Link>
                    )}
                  </span>
                  <code className="text-muted-foreground font-mono text-xs wrap-anywhere">
                    {plugin.package}
                  </code>
                  <span className="text-muted-foreground text-sm">
                    {plugin.firstParty
                      ? t('admin.providers.plugins.first-party', {
                          type: plugin.type,
                        })
                      : t('admin.providers.plugins.third-party', {
                          type: plugin.type,
                        })}
                  </span>
                </div>
                <p className="text-sm sm:max-w-96 sm:text-end">
                  <PluginState plugin={plugin} />
                </p>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

/** Where a plugin stands in the realm. Each key is written out, so the catalog check reads it. */
function PluginState({ plugin }: { readonly plugin: InstalledPlugin }) {
  const { t } = useTranslator();
  if (plugin.mismatch !== null)
    return <>{t('admin.providers.plugins.mismatch')}</>;
  if (plugin.version === 0)
    return <>{t('admin.providers.plugins.not-configured')}</>;
  return plugin.enabled ? (
    <>{t('admin.providers.plugins.on')}</>
  ) : (
    <>{t('admin.providers.plugins.off')}</>
  );
}

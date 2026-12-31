import { Alert, CopyField, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useState } from 'react';

import {
  describedChange,
  ListFailureNotice,
  ScreenHeading,
} from '../../components/administration';
import { useAskedReview } from '../../components/client-review';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  createBodyOf,
  isAlias,
  NEW_PROVIDER,
  type ProviderDraft,
  redirectUriOf,
} from '../../components/identity-provider-draft';
import {
  changedLines,
  NoRedirectUri,
  ProviderForm,
  providerPath,
  ProvidersNavigation,
  useIconChoiceText,
  useProviderLines,
  useSealSecret,
} from '../../components/identity-providers';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import { MAX_GENERIC_PROVIDERS } from '../../server/identity-provider-path';
import {
  loadNewIdentityProvider,
  type NewIdentityProviderView,
} from '../../server/identity-providers';
import { useConsoleView } from '../_signed-in';

const newIdentityProvider = createServerOnlyFn(loadNewIdentityProvider);

/**
 * A new identity provider, `/identity-providers/new` (#714, ADR-020 §3): the
 * form of a generic OpenID Connect provider. The redirect URI to register at
 * the provider follows the alias as it is typed, ready to copy, since the
 * provider asks for it before it gives a client id. Adding one is a security
 * operation: the client secret is sealed first, then the review shows every
 * setting the provider gets, and the change runs with the admin's passkey.
 */
export const Route = createFileRoute('/_signed-in/identity-providers_/new')({
  loader: () => newIdentityProvider(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.providers.create.title')
          ),
        },
      ],
    };
  },
  component: NewIdentityProviderPage,
});

function NewIdentityProviderPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="identity-providers">
      <div className="flex flex-col gap-6">
        <ProvidersNavigation view={view} />
        <section
          aria-labelledby="new-provider-heading"
          className="flex flex-col gap-6"
        >
          <ScreenHeading
            id="new-provider-heading"
            heading={t('admin.providers.create.heading')}
            body={t('admin.providers.create.body', {
              realm: view.selected.name,
            })}
          />
          {data.kind === 'shown' ? (
            data.generic >= MAX_GENERIC_PROVIDERS ? (
              <Alert variant="info">
                {t('admin.providers.create.full', {
                  count: MAX_GENERIC_PROVIDERS,
                })}
              </Alert>
            ) : (
              <NewIdentityProvider data={data} view={view} />
            )
          ) : (
            <ListFailureNotice
              failure={data}
              refused={t('admin.providers.refused')}
            />
          )}
        </section>
      </div>
    </ConsoleShell>
  );
}

type ShownNewProvider = Extract<
  NewIdentityProviderView,
  { readonly kind: 'shown' }
>;

function NewIdentityProvider({
  data,
  view,
}: {
  readonly data: ShownNewProvider;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const review = useAskedReview(view.csrf);
  const seal = useSealSecret(view.csrf);
  const linesOf = useProviderLines();
  const iconText = useIconChoiceText();
  const [sealing, setSealing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reviewCreate = async (draft: ProviderDraft) => {
    setError(null);
    const type = `oidc_${draft.alias}`;
    let sealed: string | null = null;
    if (draft.secret !== '') {
      setSealing(true);
      const result = await seal(draft.secret, {
        realmId: data.realm.id,
        operation: 'upstreamProviders.create',
      });
      setSealing(false);
      if ('failed' in result) {
        setError(result.failed);
        return;
      }
      sealed = result.sealed;
    }
    const result = await review.ask({
      heading: t('admin.providers.create.review'),
      note: t('admin.providers.create.effect'),
      change: describedChange(
        'upstreamProviders.create',
        { path: { realmId: data.realm.id }, body: createBodyOf(draft, sealed) },
        data.security,
        [
          {
            path: 'provider',
            label: t('admin.providers.field.type'),
            before: null,
            after: type,
            direction: 'loosening',
          },
          ...changedLines(
            [],
            linesOf({
              draft,
              oidc: true,
              icon: iconText(draft.icon, null),
              secret:
                sealed === null
                  ? t('admin.providers.secret.none')
                  : t('admin.providers.secret.new'),
              enabled: true,
            }),
            draft
          ),
        ]
      ),
    });
    if (result.kind === 'done') {
      window.location.assign(
        usersHref(view, providerPath(type), { done: 'created' })
      );
    }
  };

  return (
    <>
      {error === null ? null : <Alert variant="error">{error}</Alert>}
      {review.element}
      <ProviderForm
        subject={{ kind: 'new', taken: data.taken }}
        initial={NEW_PROVIDER}
        locked={review.open || sealing}
        redirectUri={(alias) => {
          const uri = redirectUriOf(data.realm.issuer, `oidc_${alias}`);
          return (
            <div data-redirect-uri className="flex flex-col gap-2">
              {uri === null ? (
                <NoRedirectUri />
              ) : !isAlias(alias) ? (
                <Text className="text-muted-foreground text-sm">
                  {t('admin.providers.redirect-uri.waiting')}
                </Text>
              ) : (
                <>
                  <CopyField
                    label={t('admin.providers.redirect-uri.label')}
                    value={uri}
                  />
                  <Text className="text-muted-foreground text-sm">
                    {t('admin.providers.redirect-uri.help')}
                  </Text>
                </>
              )}
            </div>
          );
        }}
        onReview={(draft) => {
          void reviewCreate(draft);
          return true;
        }}
      />
    </>
  );
}

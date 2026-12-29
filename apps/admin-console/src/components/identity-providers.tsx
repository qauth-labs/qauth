import type { AdminSchemas } from '@qauth-labs/admin';
import { Alert, Button, Heading, Label, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import {
  type ChangeEvent,
  type FormEvent,
  type ReactNode,
  useId,
  useState,
} from 'react';

import type { ConsoleView } from '../server/console-data';
import { PROVIDER_ICON_MAX_BYTES } from '../server/identity-provider-path';
import { hasPngSignature } from '../server/logo-image';
import {
  type DescribedField,
  NativeCheckbox,
  NativeSelect,
} from './administration';
import {
  ALIAS_MAX_LENGTH,
  AUTH_METHODS,
  type AuthMethod,
  BUILT_IN_ICONS,
  type BuiltInIcon,
  CLIENT_ID_MAX_LENGTH,
  displayProblems,
  type DraftField,
  type DraftProblem,
  draftProblems,
  type IconChoice,
  ID_TOKEN_ALGORITHMS,
  NAME_MAX_LENGTH,
  type ProviderDraft,
  SCOPES_MAX,
  scopesOf,
  SECRET_MAX_LENGTH,
  secretNeedOf,
  sendsSecret,
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
  trimmed,
  trustChanges,
  URL_MAX_LENGTH,
} from './identity-provider-draft';
import { base64Of } from './logo-field';
import { FIELD_CLASS } from './realm-policy';
import { Choice, TextField } from './scopes';
import { runSecurityOperation } from './step-up';
import { usersHref } from './users';

/**
 * WHAT THE IDENTITY PROVIDER SCREENS SHARE (#714, ADR-020 §3): the address of
 * a provider's page, the names of its settings, how a change of it is shown
 * in its diff, and its form, which adds a generic OpenID Connect provider and
 * changes a stored one, or the display settings of a plugin.
 *
 * The client secret is write-only: the form shows whether one is set, never
 * its value, and seals a new one for the operation that stores it before the
 * change is reviewed (`secrets.seal`), so the change, its approval and its
 * log carry the sealed value alone. The diff says only that it changes.
 */

/** Where the providers are explained: the admin API reference's section of them. */
export const PROVIDERS_DOCS =
  'https://docs.qauth.dev/reference/admin-api/#identity-providers';

/** The page of one provider. */
export const providerPath = (type: string) =>
  `/identity-providers/${encodeURIComponent(type)}`;

/** A client authentication method's name. Each key is written out, so the catalog check reads it. */
export function useAuthMethodName(): (method: AuthMethod) => string {
  const { t } = useTranslator();
  return (method) => {
    switch (method) {
      case 'client_secret_basic':
        return t('admin.providers.method.basic');
      case 'client_secret_post':
        return t('admin.providers.method.post');
      case 'private_key_jwt':
        return t('admin.providers.method.jwt');
    }
  };
}

/** A built-in icon's name. Each key is written out, so the catalog check reads it. */
function useBuiltInIconName(): (name: string | null) => string {
  const { t } = useTranslator();
  return (name) => {
    switch (name as BuiltInIcon | null) {
      case 'briefcase':
        return t('admin.providers.icon.briefcase');
      case 'building':
        return t('admin.providers.icon.building');
      case 'globe':
        return t('admin.providers.icon.globe');
      case 'graduation-cap':
        return t('admin.providers.icon.graduation-cap');
      case 'key':
        return t('admin.providers.icon.key');
      case 'landmark':
        return t('admin.providers.icon.landmark');
      case 'shield':
        return t('admin.providers.icon.shield');
      case 'users':
        return t('admin.providers.icon.users');
      default:
        return name ?? t('admin.providers.icon.none');
    }
  };
}

/** A provider's icon, in words: a built-in one's name, an uploaded one, or none. */
export function useIconText(): (
  icon: AdminSchemas.AdminUpstreamProviderIcon | null
) => string {
  const { t } = useTranslator();
  const builtIn = useBuiltInIconName();
  return (icon) =>
    icon === null
      ? t('admin.providers.icon.none')
      : icon.kind === 'uploaded'
        ? t('admin.providers.icon.uploaded')
        : builtIn(icon.name);
}

/**
 * Whether nobody can sign in through a generic provider as it is stored: its settings cannot be
 * read, it holds no client secret, or it signs with a key nothing makes yet. The sign-in page
 * lists no such provider, on or not.
 */
const signsNobodyIn = ({
  kind,
  oidc,
}: Pick<AdminSchemas.AdminUpstreamProvider, 'kind' | 'oidc'>): boolean =>
  kind === 'oidc' &&
  (oidc === null ||
    !sendsSecret(oidc.token_endpoint_auth_method) ||
    !oidc.clientSecretSet);

/** Where a provider stands, in words: on or off, and whether the sign-in page lists it. */
export function useProviderState(): (
  provider: Pick<
    AdminSchemas.AdminUpstreamProvider,
    'enabled' | 'hidden' | 'kind' | 'oidc'
  >
) => string {
  const { t } = useTranslator();
  return (provider) =>
    !provider.enabled
      ? t('admin.providers.state.off')
      : signsNobodyIn(provider)
        ? t('admin.providers.state.unready')
        : provider.hidden
          ? t('admin.providers.state.hidden')
          : t('admin.providers.state.on');
}

/** Yes or no, as a diff and a page say it. */
export function useYesNo(): (value: boolean) => string {
  const { t } = useTranslator();
  return (value) =>
    value ? t('admin.providers.yes') : t('admin.providers.no');
}

/** One line of a provider, as its diff and its page show it. */
export interface ProviderLine {
  readonly path: string;
  readonly label: string;
  readonly value: string;
  readonly mono?: boolean;
}

/** What a set of lines shows: the form of a provider, with its icon and its secret in words. */
export interface ShownDraft {
  readonly draft: ProviderDraft;
  /** Whether it has the settings of a generic provider; a plugin's form has none. */
  readonly oidc: boolean;
  readonly icon: string;
  /** The client secret, in words: set, not set, or set to a new value. */
  readonly secret: string;
  /** Whether the lines say if the provider is on: a new one's do. */
  readonly enabled: boolean;
}

/** The lines of a provider, in the order an approver reads them. */
export function useProviderLines(): (shown: ShownDraft) => ProviderLine[] {
  const { t } = useTranslator();
  const methodName = useAuthMethodName();
  const yesNo = useYesNo();
  return ({ draft, oidc, icon, secret, enabled }) => [
    {
      path: 'displayName',
      label: t('admin.providers.field.name'),
      value: draft.displayName,
    },
    ...(oidc
      ? [
          {
            path: 'issuer',
            label: t('admin.providers.field.issuer'),
            value: draft.issuer,
            mono: true,
          },
          {
            path: 'client_id',
            label: t('admin.providers.field.client-id'),
            value: draft.clientId,
            mono: true,
          },
          {
            path: 'method',
            label: t('admin.providers.field.method'),
            value: methodName(draft.method),
          },
          ...(sendsSecret(draft.method)
            ? []
            : [
                {
                  path: 'signingAlgorithm',
                  label: t('admin.providers.field.signing-algorithm'),
                  value: draft.signingAlgorithm,
                },
              ]),
          {
            path: 'clientSecret',
            label: t('admin.providers.field.secret'),
            value: secret,
          },
          {
            path: 'scopes',
            label: t('admin.providers.field.scopes'),
            value: scopesOf(draft).join(' '),
            mono: true,
          },
          {
            path: 'endpoints',
            label: t('admin.providers.field.endpoints'),
            value: draft.manual
              ? t('admin.providers.endpoints.manual')
              : t('admin.providers.endpoints.discovery'),
          },
          ...(draft.manual
            ? [
                {
                  path: 'endpoints.authorization',
                  label: t('admin.providers.field.authorization'),
                  value: draft.authorization,
                  mono: true,
                },
                {
                  path: 'endpoints.token',
                  label: t('admin.providers.field.token'),
                  value: draft.token,
                  mono: true,
                },
                {
                  path: 'endpoints.jwks',
                  label: t('admin.providers.field.jwks'),
                  value: draft.jwks,
                  mono: true,
                },
                {
                  path: 'endpoints.userinfo',
                  label: t('admin.providers.field.userinfo'),
                  value:
                    draft.userinfo === ''
                      ? t('admin.providers.none')
                      : draft.userinfo,
                  mono: draft.userinfo !== '',
                },
                {
                  path: 'endpoints.issParameterSupported',
                  label: t('admin.providers.field.iss-parameter'),
                  value: yesNo(draft.issParameterSupported),
                },
              ]
            : []),
          {
            path: 'responseMode',
            label: t('admin.providers.field.response-mode'),
            value: draft.responseMode,
            mono: true,
          },
          {
            path: 'idTokenSigningAlgorithms',
            label: t('admin.providers.field.algorithms'),
            value: ID_TOKEN_ALGORITHMS.filter((algorithm) =>
              draft.idTokenAlgorithms.includes(algorithm)
            ).join(', '),
          },
          {
            path: 'fetchUserinfo',
            label: t('admin.providers.field.fetch-userinfo'),
            value: yesNo(draft.fetchUserinfo),
          },
        ]
      : []),
    ...(enabled
      ? [
          {
            path: 'enabled',
            label: t('admin.providers.field.enabled'),
            value: yesNo(draft.enabled),
          },
        ]
      : []),
    {
      path: 'hidden',
      label: t('admin.providers.field.hidden'),
      value: yesNo(draft.hidden),
    },
    {
      path: 'marksVerified',
      label: t('admin.providers.field.marks-verified'),
      value: yesNo(draft.marksVerified),
    },
    { path: 'icon', label: t('admin.providers.field.icon'), value: icon },
  ];
}

/**
 * Which way a changed line moves, as the server counts it (the realm file's `identityProviders`
 * section): the display settings move neither way; the verified switch and turning a provider on
 * loosen, and turning either off tightens; who answers for the people who sign in, and how, is
 * never known to narrow access.
 */
function lineDirection(
  path: string,
  after: ProviderDraft
): DescribedField['direction'] {
  switch (path) {
    case 'displayName':
    case 'icon':
    case 'hidden':
    case 'order':
      return 'neutral';
    case 'marksVerified':
      return after.marksVerified ? 'loosening' : 'tightening';
    case 'enabled':
      return after.enabled ? 'loosening' : 'tightening';
    default:
      return 'loosening';
  }
}

/** The lines that change from `before`, `[]` for a new provider, to `after`, as a diff shows them. */
export function changedLines(
  before: readonly ProviderLine[],
  after: readonly ProviderLine[],
  draft: ProviderDraft
): DescribedField[] {
  const paths = [...new Set([...after, ...before].map((line) => line.path))];
  return paths.flatMap((path) => {
    const was = before.find((line) => line.path === path);
    const now = after.find((line) => line.path === path);
    return was?.value === now?.value
      ? []
      : [
          {
            path,
            label: (now ?? was)?.label ?? path,
            before: was?.value ?? null,
            after: now?.value ?? null,
            direction: lineDirection(path, draft),
          },
        ];
  });
}

/** The icon a form's choice gives, in words, of a provider that has `held`. */
export function useIconChoiceText(): (
  choice: IconChoice,
  held: AdminSchemas.AdminUpstreamProviderIcon | null
) => string {
  const { t } = useTranslator();
  const iconText = useIconText();
  const builtIn = useBuiltInIconName();
  return (choice, held) => {
    switch (choice.kind) {
      case 'keep':
      case 'pending':
        return iconText(held);
      case 'none':
        return t('admin.providers.icon.none');
      case 'builtin':
        return builtIn(choice.name);
      case 'upload':
        return t('admin.providers.icon.upload-text', { file: choice.file });
    }
  };
}

/** Where a client secret is sealed for: the operation that stores it, and the provider it is of. */
export interface SecretTarget {
  readonly realmId: string;
  readonly operation: 'upstreamProviders.create' | 'upstreamProviders.update';
  /** The stored provider, for an update. */
  readonly provider?: string;
}

/**
 * Seal a client secret for the one operation that stores it (`secrets.seal`): the sealed value,
 * or what the page says when it could not be sealed.
 */
export function useSealSecret(
  csrf: string
): (
  secret: string,
  target: SecretTarget
) => Promise<{ readonly sealed: string } | { readonly failed: string }> {
  const { t } = useTranslator();
  return async (secret, { realmId, operation, provider }) => {
    let result;
    try {
      result = await runSecurityOperation(
        {
          operation: 'secrets.seal',
          request: {
            path: { realmId },
            body: {
              operation,
              member: '/clientSecret',
              ...(provider === undefined ? {} : { params: { provider } }),
              value: secret,
            },
          },
        },
        {
          csrf,
          returnTo: `${window.location.pathname}${window.location.search}`,
        }
      );
    } catch {
      return { failed: t('admin.step-up.lost') };
    }
    const data = (result.kind === 'done' ? result.data : null) as {
      readonly sealed?: unknown;
    } | null;
    if (typeof data?.sealed === 'string') return { sealed: data.sealed };
    return {
      failed:
        result.kind === 'refused'
          ? t('admin.step-up.refused', { errorCode: result.code })
          : result.kind === 'signedOut'
            ? t('admin.step-up.signed-out')
            : t('admin.providers.seal-failed'),
    };
  };
}

/** What the form is of: a new provider, or a stored one. */
export type FormSubject =
  | {
      readonly kind: 'new';
      /** The types the realm holds: an alias among them is taken. */
      readonly taken: readonly string[];
    }
  | {
      readonly kind: 'stored';
      readonly provider: AdminSchemas.AdminUpstreamProviderDetail;
    };

/**
 * The form of a provider: its name, its icon and whether the sign-in page lists it; for a generic
 * provider its settings, its client secret, which it shows as set or not set alone, and its
 * endpoints, from the issuer's discovery document or set by hand; and the verified switch. It asks
 * for the client secret again when the change sends it elsewhere, and, when a change makes a
 * provider with linked accounts another one, for the admin's word that they are unlinked.
 */
export function ProviderForm({
  subject,
  initial,
  locked,
  redirectUri,
  onReview,
}: {
  readonly subject: FormSubject;
  readonly initial: ProviderDraft;
  readonly locked: boolean;
  /** A new provider's redirect URI, shown under its alias as it is typed. */
  readonly redirectUri?: (alias: string) => ReactNode;
  /** Opens the review of `draft`; answers `false` when it changes nothing, which the form then says. */
  readonly onReview: (draft: ProviderDraft) => boolean;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [draft, setDraft] = useState(initial);
  const [problems, setProblems] = useState<
    Partial<Record<DraftField, DraftProblem>>
  >({});
  const [unlink, setUnlink] = useState(false);
  const [unlinkMissing, setUnlinkMissing] = useState(false);
  const [unchanged, setUnchanged] = useState(false);
  const [iconError, setIconError] = useState<string | undefined>();
  const set = (change: Partial<ProviderDraft>) => {
    setDraft((current) => ({ ...current, ...change }));
    setUnchanged(false);
  };
  const stored = subject.kind === 'stored' ? subject.provider : null;
  const generic = stored === null || stored.kind === 'oidc';
  const before = stored?.oidc ?? null;
  const sent = trimmed(draft);
  const linked = stored?.linkedCredentials ?? 0;
  const unlinks = generic && linked > 0 && trustChanges(before, sent);
  const need = generic ? secretNeedOf(before, sent) : null;

  const problemText = (field: DraftField): string | undefined => {
    switch (problems[field]) {
      case undefined:
        return undefined;
      case 'alias':
        return t('admin.providers.problem.alias', { count: ALIAS_MAX_LENGTH });
      case 'alias-taken':
        return t('admin.providers.problem.alias-taken');
      case 'name':
        return t('admin.providers.problem.name', { count: NAME_MAX_LENGTH });
      case 'issuer':
        return t('admin.providers.problem.issuer');
      case 'url':
        return t('admin.providers.problem.url');
      case 'client-id':
        return t('admin.providers.problem.client-id', {
          count: CLIENT_ID_MAX_LENGTH,
        });
      case 'secret':
        return t('admin.providers.problem.secret', {
          count: SECRET_MAX_LENGTH,
        });
      case 'secret-needed':
        return t('admin.providers.problem.secret-needed');
      case 'secret-moved':
        return t('admin.providers.problem.secret-moved');
      case 'scopes':
        return t('admin.providers.problem.scopes', { count: SCOPES_MAX });
      case 'algorithms':
        return t('admin.providers.problem.algorithms');
      case 'icon':
        return t('admin.providers.problem.icon');
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (locked) return;
    const found = generic
      ? draftProblems(sent, {
          before,
          ...(subject.kind === 'new' ? { taken: subject.taken } : {}),
        })
      : displayProblems(sent);
    setProblems(found);
    setUnlinkMissing(unlinks && !unlink);
    if (Object.keys(found).length > 0 || (unlinks && !unlink)) return;
    setUnchanged(!onReview(sent));
  };

  return (
    <form
      className="rounded-surface border-border flex flex-col gap-6 border p-4"
      onSubmit={submit}
      noValidate
      aria-labelledby={`${id}-heading`}
      data-provider-form
    >
      <Heading level={2} id={`${id}-heading`}>
        {stored === null
          ? t('admin.providers.create.form')
          : t('admin.providers.update.form')}
      </Heading>
      {stored !== null && generic && before === null ? (
        <Alert variant="warning">{t('admin.providers.unreadable')}</Alert>
      ) : null}
      <div className="flex flex-col gap-4">
        <TextField
          id={`${id}-name`}
          label={t('admin.providers.field.name')}
          value={draft.displayName}
          onChange={(displayName) => set({ displayName })}
          maxLength={NAME_MAX_LENGTH}
          help={t('admin.providers.name-help')}
          error={problemText('displayName')}
        />
        {stored === null ? (
          <>
            <TextField
              id={`${id}-alias`}
              label={t('admin.providers.field.alias')}
              value={draft.alias}
              onChange={(alias) => set({ alias })}
              maxLength={ALIAS_MAX_LENGTH}
              help={t('admin.providers.alias-help')}
              error={problemText('alias')}
              mono
            />
            {redirectUri?.(sent.alias)}
          </>
        ) : null}
      </div>
      {generic ? (
        <>
          <fieldset className="flex min-w-0 flex-col gap-4">
            <legend className="text-foreground mb-2 font-semibold">
              {t('admin.providers.section.connection')}
            </legend>
            <TextField
              id={`${id}-issuer`}
              label={t('admin.providers.field.issuer')}
              value={draft.issuer}
              onChange={(issuer) => set({ issuer })}
              maxLength={URL_MAX_LENGTH}
              help={t('admin.providers.issuer-help')}
              error={problemText('issuer')}
              mono
            />
            <TextField
              id={`${id}-client-id`}
              label={t('admin.providers.field.client-id')}
              value={draft.clientId}
              onChange={(clientId) => set({ clientId })}
              maxLength={CLIENT_ID_MAX_LENGTH}
              help={t('admin.providers.client-id-help')}
              error={problemText('clientId')}
              mono
            />
            <AuthenticationFields
              id={id}
              draft={draft}
              set={set}
              secretSet={before?.clientSecretSet === true}
              needed={need !== null}
              error={problemText('secret')}
            />
            <TextField
              id={`${id}-scopes`}
              label={t('admin.providers.field.scopes')}
              value={draft.scopes}
              onChange={(scopes) => set({ scopes })}
              maxLength={4096}
              help={t('admin.providers.scopes-help')}
              error={problemText('scopes')}
              mono
            />
          </fieldset>
          <EndpointFields
            id={id}
            draft={draft}
            set={set}
            problemText={problemText}
          />
          <AdvancedFields
            id={id}
            draft={draft}
            set={set}
            error={problemText('idTokenAlgorithms')}
          />
        </>
      ) : null}
      <fieldset className="flex min-w-0 flex-col gap-4">
        <legend className="text-foreground mb-2 font-semibold">
          {t('admin.providers.section.sign-in')}
        </legend>
        <IconFields
          draft={draft}
          set={set}
          held={stored?.icon ?? null}
          error={iconError ?? problemText('icon')}
          onError={setIconError}
        />
        <NativeCheckbox
          checked={draft.hidden}
          onChange={(hidden) => set({ hidden })}
          description={t('admin.providers.hidden-help')}
        >
          {t('admin.providers.field.hidden')}
        </NativeCheckbox>
        <NativeCheckbox
          checked={draft.marksVerified}
          onChange={(marksVerified) => set({ marksVerified })}
          description={t('admin.providers.marks-verified-help')}
        >
          {t('admin.providers.field.marks-verified')}
        </NativeCheckbox>
        {stored === null ? (
          <NativeCheckbox
            checked={draft.enabled}
            onChange={(enabled) => set({ enabled })}
            description={t('admin.providers.enabled-help')}
          >
            {t('admin.providers.field.enabled')}
          </NativeCheckbox>
        ) : null}
      </fieldset>
      {unlinks ? (
        <div data-unlink className="flex flex-col gap-3">
          <Alert variant="warning">
            {t('admin.providers.unlink.body', { count: linked })}
          </Alert>
          <NativeCheckbox checked={unlink} onChange={setUnlink}>
            {t('admin.providers.unlink.confirm', { count: linked })}
          </NativeCheckbox>
          {unlinkMissing && !unlink ? (
            <p role="alert" className="text-destructive text-sm">
              {t('admin.providers.unlink.missing')}
            </p>
          ) : null}
        </div>
      ) : null}
      {unchanged ? (
        <p role="status" className="text-muted-foreground text-sm">
          {t('admin.realm-roles.unchanged')}
        </p>
      ) : null}
      <div>
        <Button type="submit" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
      </div>
    </form>
  );
}

type SetDraft = (change: Partial<ProviderDraft>) => void;

/** How QAuth authenticates at the provider, and the client secret, write-only. */
function AuthenticationFields({
  id,
  draft,
  set,
  secretSet,
  needed,
  error,
}: {
  readonly id: string;
  readonly draft: ProviderDraft;
  readonly set: SetDraft;
  /** Whether the provider holds a client secret. */
  readonly secretSet: boolean;
  /** Whether the change needs one entered. */
  readonly needed: boolean;
  readonly error: string | undefined;
}) {
  const { t } = useTranslator();
  const methodName = useAuthMethodName();
  const help = needed
    ? secretSet
      ? t('admin.providers.secret-help.moved')
      : t('admin.providers.secret-help.needed')
    : secretSet
      ? t('admin.providers.secret-help.keep')
      : t('admin.providers.secret-help.missing');
  return (
    <>
      <NativeSelect
        label={t('admin.providers.field.method')}
        value={draft.method}
        // A secret typed for one method is not kept for one that sends none.
        onChange={(method) => set({ method: method as AuthMethod, secret: '' })}
        options={AUTH_METHODS.map((method) => ({
          value: method,
          label: methodName(method),
        }))}
        description={t('admin.providers.method-help')}
      />
      {sendsSecret(draft.method) ? (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-secret`}>
            {t('admin.providers.field.secret')}
          </Label>
          <input
            id={`${id}-secret`}
            type="password"
            autoComplete="new-password"
            value={draft.secret}
            onChange={(event) => set({ secret: event.target.value })}
            aria-describedby={
              error === undefined
                ? `${id}-secret-help`
                : `${id}-secret-error ${id}-secret-help`
            }
            aria-invalid={error === undefined ? undefined : true}
            className={`${FIELD_CLASS} sm:max-w-96`}
          />
          {error === undefined ? null : (
            <p id={`${id}-secret-error`} className="text-destructive text-sm">
              {error}
            </p>
          )}
          <p id={`${id}-secret-help`} className="text-muted-foreground text-sm">
            {help}
          </p>
        </div>
      ) : (
        <>
          <NativeSelect
            label={t('admin.providers.field.signing-algorithm')}
            value={draft.signingAlgorithm}
            onChange={(signingAlgorithm) =>
              set({ signingAlgorithm: signingAlgorithm as SigningAlgorithm })
            }
            options={SIGNING_ALGORITHMS.map((name) => ({
              value: name,
              label: name,
            }))}
          />
          <Alert variant="warning">{t('admin.providers.jwt-key')}</Alert>
        </>
      )}
    </>
  );
}

/** Where the endpoints come from: the issuer's discovery document, or the form. */
function EndpointFields({
  id,
  draft,
  set,
  problemText,
}: {
  readonly id: string;
  readonly draft: ProviderDraft;
  readonly set: SetDraft;
  readonly problemText: (field: DraftField) => string | undefined;
}) {
  const { t } = useTranslator();
  return (
    <fieldset
      className="flex min-w-0 flex-col gap-4"
      aria-describedby={`${id}-endpoints-help`}
    >
      <legend className="text-foreground mb-2 font-semibold">
        {t('admin.providers.field.endpoints')}
      </legend>
      <p id={`${id}-endpoints-help`} className="text-muted-foreground text-sm">
        {t('admin.providers.endpoints-help')}
      </p>
      <Choice
        id={`${id}-discovery`}
        name={`${id}-endpoints`}
        checked={!draft.manual}
        onChange={() => set({ manual: false })}
      >
        {t('admin.providers.endpoints.discovery')}
      </Choice>
      <Choice
        id={`${id}-manual`}
        name={`${id}-endpoints`}
        checked={draft.manual}
        onChange={() => set({ manual: true })}
      >
        {t('admin.providers.endpoints.manual')}
      </Choice>
      {draft.manual ? (
        <>
          <TextField
            id={`${id}-authorization`}
            label={t('admin.providers.field.authorization')}
            value={draft.authorization}
            onChange={(authorization) => set({ authorization })}
            maxLength={URL_MAX_LENGTH}
            error={problemText('authorization')}
            mono
          />
          <TextField
            id={`${id}-token`}
            label={t('admin.providers.field.token')}
            value={draft.token}
            onChange={(token) => set({ token })}
            maxLength={URL_MAX_LENGTH}
            error={problemText('token')}
            mono
          />
          <TextField
            id={`${id}-jwks`}
            label={t('admin.providers.field.jwks')}
            value={draft.jwks}
            onChange={(jwks) => set({ jwks })}
            maxLength={URL_MAX_LENGTH}
            error={problemText('jwks')}
            mono
          />
          <TextField
            id={`${id}-userinfo`}
            label={t('admin.providers.field.userinfo')}
            value={draft.userinfo}
            onChange={(userinfo) => set({ userinfo })}
            maxLength={URL_MAX_LENGTH}
            help={t('admin.providers.userinfo-help')}
            error={problemText('userinfo')}
            mono
          />
          <NativeCheckbox
            checked={draft.issParameterSupported}
            onChange={(issParameterSupported) => set({ issParameterSupported })}
            description={t('admin.providers.iss-parameter-help')}
          >
            {t('admin.providers.field.iss-parameter')}
          </NativeCheckbox>
        </>
      ) : null}
    </fieldset>
  );
}

/** The settings few providers need changed, closed until one is wrong or the admin opens them. */
function AdvancedFields({
  id,
  draft,
  set,
  error,
}: {
  readonly id: string;
  readonly draft: ProviderDraft;
  readonly set: SetDraft;
  readonly error: string | undefined;
}) {
  const { t } = useTranslator();
  const failed = error !== undefined;
  return (
    <details key={failed ? 'open' : 'closed'} open={failed}>
      <summary className="text-primary-text cursor-pointer text-sm underline-offset-4 hover:underline">
        {t('admin.providers.section.advanced')}
      </summary>
      <div className="flex flex-col gap-4 pt-4">
        <NativeSelect
          label={t('admin.providers.field.response-mode')}
          value={draft.responseMode}
          onChange={(mode) =>
            set({ responseMode: mode === 'form_post' ? 'form_post' : 'query' })
          }
          options={[
            { value: 'query', label: 'query' },
            { value: 'form_post', label: 'form_post' },
          ]}
          description={t('admin.providers.response-mode-help')}
        />
        <fieldset
          className="flex min-w-0 flex-col gap-2"
          aria-describedby={`${id}-algorithms-help`}
        >
          <legend className="text-foreground mb-1 text-sm font-medium">
            {t('admin.providers.field.algorithms')}
          </legend>
          <p
            id={`${id}-algorithms-help`}
            className="text-muted-foreground text-sm"
          >
            {error === undefined ? (
              t('admin.providers.algorithms-help')
            ) : (
              <span className="text-destructive">{error}</span>
            )}
          </p>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {ID_TOKEN_ALGORITHMS.map((algorithm) => (
              <NativeCheckbox
                key={algorithm}
                checked={draft.idTokenAlgorithms.includes(algorithm)}
                onChange={(checked) =>
                  set({
                    idTokenAlgorithms: checked
                      ? [...draft.idTokenAlgorithms, algorithm]
                      : draft.idTokenAlgorithms.filter(
                          (entry) => entry !== algorithm
                        ),
                  })
                }
              >
                {algorithm}
              </NativeCheckbox>
            ))}
          </div>
        </fieldset>
        <NativeCheckbox
          checked={draft.fetchUserinfo}
          onChange={(fetchUserinfo) => set({ fetchUserinfo })}
          description={t('admin.providers.fetch-userinfo-help')}
        >
          {t('admin.providers.field.fetch-userinfo')}
        </NativeCheckbox>
      </div>
    </details>
  );
}

/** The value of the icon choice that uploads a picture. */
const UPLOAD = 'upload';

/**
 * The icon on the provider's button: none, a built-in one, or a PNG chosen here. The file is
 * checked before it is taken, a PNG of at most 64 KiB; the admin API checks it again and
 * re-encodes it.
 */
function IconFields({
  draft,
  set,
  held,
  error,
  onError,
}: {
  readonly draft: ProviderDraft;
  readonly set: SetDraft;
  readonly held: AdminSchemas.AdminUpstreamProviderIcon | null;
  readonly error: string | undefined;
  readonly onError: (error: string | undefined) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const builtInName = useBuiltInIconName();
  const { icon } = draft;
  const uploaded = held?.kind === 'uploaded';
  const valueOf = (): string => {
    switch (icon.kind) {
      case 'keep':
        return held === null
          ? 'none'
          : uploaded
            ? 'keep'
            : `builtin:${held.name ?? ''}`;
      case 'none':
        return 'none';
      case 'builtin':
        return `builtin:${icon.name}`;
      case 'pending':
      case 'upload':
        return UPLOAD;
    }
  };
  const value = valueOf();
  const choose = (next: string) => {
    onError(undefined);
    if (next === UPLOAD) set({ icon: { kind: 'pending' } });
    else if (next === 'keep') set({ icon: { kind: 'keep' } });
    else if (next === 'none') set({ icon: { kind: 'none' } });
    else
      set({
        icon: {
          kind: 'builtin',
          name: next.slice('builtin:'.length) as BuiltInIcon,
        },
      });
  };
  const chosen = async (event: ChangeEvent<HTMLInputElement>) => {
    const input = event.currentTarget;
    const file = input.files?.[0];
    // Until a file passes the checks, none is chosen, and the form is not sent.
    set({ icon: { kind: 'pending' } });
    onError(undefined);
    if (file === undefined) return;
    if (file.size > PROVIDER_ICON_MAX_BYTES) {
      onError(t('admin.providers.icon.too-large'));
      return;
    }
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(await file.arrayBuffer());
    } catch {
      onError(t('admin.providers.icon.unreadable'));
      return;
    }
    if (!hasPngSignature(bytes)) {
      onError(t('admin.providers.icon.not-png'));
      return;
    }
    set({ icon: { kind: 'upload', image: base64Of(bytes), file: file.name } });
  };
  // A built-in icon a newer server named is a choice too, so the form shows what is stored.
  const names: readonly string[] =
    held?.kind === 'builtin' &&
    held.name !== null &&
    !(BUILT_IN_ICONS as readonly string[]).includes(held.name)
      ? [...BUILT_IN_ICONS, held.name]
      : BUILT_IN_ICONS;
  return (
    <div className="flex flex-col gap-3">
      <NativeSelect
        label={t('admin.providers.field.icon')}
        value={value}
        onChange={choose}
        options={[
          { value: 'none', label: t('admin.providers.icon.none') },
          ...(uploaded
            ? [{ value: 'keep', label: t('admin.providers.icon.uploaded') }]
            : []),
          ...names.map((name) => ({
            value: `builtin:${name}`,
            label: builtInName(name),
          })),
          { value: UPLOAD, label: t('admin.providers.icon.upload') },
        ]}
        description={t('admin.providers.icon-help')}
      />
      {value === UPLOAD ? (
        <div className="flex min-w-0 flex-col gap-1.5">
          <Label htmlFor={`${id}-file`}>{t('admin.providers.icon.file')}</Label>
          <input
            id={`${id}-file`}
            type="file"
            accept="image/png"
            aria-describedby={
              error === undefined ? `${id}-file-help` : `${id}-file-error`
            }
            aria-invalid={error === undefined ? undefined : true}
            onChange={(event) => void chosen(event)}
            className="text-foreground file:rounded-control file:border-input file:bg-background file:text-foreground max-w-full text-sm file:me-3 file:min-h-10 file:border file:px-3 file:text-sm"
          />
          {error === undefined ? (
            <p id={`${id}-file-help`} className="text-muted-foreground text-sm">
              {t('admin.providers.icon.file-help')}
            </p>
          ) : (
            <p
              id={`${id}-file-error`}
              role="alert"
              className="text-destructive text-sm"
            >
              {error}
            </p>
          )}
        </div>
      ) : null}
    </div>
  );
}

/** The way back to the list, and to the documentation. */
export function ProvidersNavigation({ view }: { readonly view: ConsoleView }) {
  const { t } = useTranslator();
  return (
    <p className="flex flex-wrap gap-x-4 gap-y-2">
      <Link href={usersHref(view, '/identity-providers')}>
        {t('admin.providers.back')}
      </Link>
      <Link href={PROVIDERS_DOCS}>{t('admin.providers.docs')}</Link>
    </p>
  );
}

/** What the console could not build a redirect URI from: the realm has no issuer yet. */
export function NoRedirectUri() {
  const { t } = useTranslator();
  return (
    <Text className="text-muted-foreground text-sm">
      {t('admin.providers.redirect-uri.none')}
    </Text>
  );
}

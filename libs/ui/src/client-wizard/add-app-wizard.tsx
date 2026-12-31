import {
  type FormEvent,
  type ReactNode,
  type Ref,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';
import { flushSync } from 'react-dom';

import { useTranslator } from '../i18n';
import { cn } from '../lib/utils';
import { Alert } from '../primitives/alert';
import { Button, buttonVariants } from '../primitives/button';
import { CopyField } from '../primitives/copy-field';
import { Heading } from '../primitives/heading';
import { Input } from '../primitives/input';
import { KeyValueList } from '../primitives/key-value-list';
import { Label } from '../primitives/label';
import { Link } from '../primitives/link';
import { Text } from '../primitives/text';
import { snippetsForApp } from '../sdk-snippets';
import {
  APP_TYPES,
  type AppType,
  type ClientEnvironment,
  isSecretMethod,
  profileOf,
  type RedirectForm,
  type TokenEndpointAuthMethod,
  type WizardGrantType,
} from './app-types';
import {
  type AdminSetting,
  type AppDetails,
  type AppHost,
  authMethodOf,
  type ClientPlan,
  type DetailsField,
  detailsFor,
  type DetailsProblem,
  detailsProblems,
  environmentOf,
  keysAsked,
  planOf,
  showsSecret,
} from './plan';

/** The client the server made: what the last step shows. */
export interface CreatedClient {
  readonly id: string;
  readonly clientId: string;
  readonly name: string;
  /** The secret, answered once; shown only when the client authenticates with it. */
  readonly clientSecret?: string;
}

/** What came of a create: the client, why it was not made, or that nobody can tell. */
export type CreateOutcome =
  | { readonly ok: true; readonly client: CreatedClient }
  | {
      readonly ok: false;
      readonly mayExist?: false;
      readonly message: string;
    }
  /**
   * The client may exist: it was made and its answer cannot be read, or no answer came. The wizard
   * says that none came where there is no `message`.
   */
  | {
      readonly ok: false;
      readonly mayExist: true;
      readonly message?: string;
    };

/** Where the wizard's links lead on the surface that shows it. */
export interface AddAppLinks {
  /** The client list: Cancel. */
  readonly clients: string;
  /** The full form, for people who know what they want. */
  readonly advanced: string;
  /** A created client's page. */
  readonly client: (id: string) => string;
  /** The resource server registration (DEV-03), once the surface has it. */
  readonly resourceServer?: string;
}

type Translate = ReturnType<typeof useTranslator>['t'];

type StepName = 'type' | 'details' | 'review' | 'created';

// Each message key is written out where a message is used, so the catalog check finds it.
function stepLabel(t: Translate, step: StepName): string {
  switch (step) {
    case 'type':
      return t('ui.client-wizard.steps.type');
    case 'details':
      return t('ui.client-wizard.steps.details');
    case 'review':
      return t('ui.client-wizard.steps.review');
    case 'created':
      return t('ui.client-wizard.steps.created');
  }
}

function typeTitle(t: Translate, type: AppType): string {
  switch (type) {
    case 'web':
      return t('ui.client-wizard.type.web.title');
    case 'spa':
      return t('ui.client-wizard.type.spa.title');
    case 'native':
      return t('ui.client-wizard.type.native.title');
    case 'mcp-server':
      return t('ui.client-wizard.type.mcp-server.title');
    case 'agent':
      return t('ui.client-wizard.type.agent.title');
    case 'machine':
      return t('ui.client-wizard.type.machine.title');
  }
}

function typeDescription(t: Translate, type: AppType): string {
  switch (type) {
    case 'web':
      return t('ui.client-wizard.type.web.description');
    case 'spa':
      return t('ui.client-wizard.type.spa.description');
    case 'native':
      return t('ui.client-wizard.type.native.description');
    case 'mcp-server':
      return t('ui.client-wizard.type.mcp-server.description');
    case 'agent':
      return t('ui.client-wizard.type.agent.description');
    case 'machine':
      return t('ui.client-wizard.type.machine.description');
  }
}

function methodLabel(t: Translate, method: TokenEndpointAuthMethod): string {
  switch (method) {
    case 'none':
      return t('ui.client-wizard.method.none');
    case 'client_secret_basic':
      return t('ui.client-wizard.method.client-secret-basic');
    case 'client_secret_post':
      return t('ui.client-wizard.method.client-secret-post');
    case 'private_key_jwt':
      return t('ui.client-wizard.method.private-key-jwt');
  }
}

function grantLabel(t: Translate, grant: WizardGrantType): string {
  switch (grant) {
    case 'authorization_code':
      return t('ui.client-wizard.grant.authorization-code');
    case 'refresh_token':
      return t('ui.client-wizard.grant.refresh-token');
    case 'client_credentials':
      return t('ui.client-wizard.grant.client-credentials');
    case 'urn:ietf:params:oauth:grant-type:token-exchange':
      return t('ui.client-wizard.grant.token-exchange');
  }
}

function environmentLabel(
  t: Translate,
  environment: ClientEnvironment
): string {
  switch (environment) {
    case 'development':
      return t('ui.client-wizard.environment.development');
    case 'staging':
      return t('ui.client-wizard.environment.staging');
    case 'production':
      return t('ui.client-wizard.environment.production');
  }
}

function environmentDescription(
  t: Translate,
  environment: ClientEnvironment
): string {
  switch (environment) {
    case 'development':
      return t('ui.client-wizard.environment.development-description');
    case 'staging':
      return t('ui.client-wizard.environment.staging-description');
    case 'production':
      return t('ui.client-wizard.environment.production-description');
  }
}

function adminSettingLabel(t: Translate, setting: AdminSetting): string {
  switch (setting) {
    case 'dpop':
      return t('ui.client-wizard.admin.dpop');
    case 'agent':
      return t('ui.client-wizard.admin.agent');
    case 'keys':
      return t('ui.client-wizard.admin.keys');
  }
}

function problemMessage(t: Translate, problem: DetailsProblem): string {
  const uri = problem.uri ?? '';
  switch (problem.code) {
    case 'name-required':
      return t('ui.client-wizard.problem.name-required');
    case 'name-too-long':
      return t('ui.client-wizard.problem.name-too-long');
    case 'description-too-long':
      return t('ui.client-wizard.problem.description-too-long');
    case 'redirect-required':
      return t('ui.client-wizard.problem.redirect-required');
    case 'redirect-too-many':
      return t('ui.client-wizard.problem.redirect-too-many');
    case 'redirect-too-long':
      return t('ui.client-wizard.problem.redirect-too-long');
    case 'redirect-invalid':
      return t('ui.client-wizard.problem.redirect-invalid', { uri });
    case 'redirect-fragment':
      return t('ui.client-wizard.problem.redirect-fragment', { uri });
    case 'redirect-https':
      return t('ui.client-wizard.problem.redirect-https', { uri });
    case 'redirect-loopback':
      return t('ui.client-wizard.problem.redirect-loopback', { uri });
    case 'redirect-native':
      return t('ui.client-wizard.problem.redirect-native', { uri });
    case 'scopes-required':
      return t('ui.client-wizard.problem.scopes-required');
    case 'scopes-too-many':
      return t('ui.client-wizard.problem.scopes-too-many');
    case 'scope-too-long':
      return t('ui.client-wizard.problem.scope-too-long');
    case 'jwks-uri-required':
      return t('ui.client-wizard.problem.jwks-uri-required');
    case 'jwks-uri':
      return t('ui.client-wizard.problem.jwks-uri');
  }
}

/** The redirect URI field's help and example, by form and by whether loopback URLs are allowed. */
function redirectHelp(
  t: Translate,
  form: RedirectForm,
  environment: ClientEnvironment
) {
  if (form === 'native') {
    return {
      help: t('ui.client-wizard.details.redirect-help-native'),
      placeholder: 'com.example.app:/callback',
    };
  }
  return environment === 'development'
    ? {
        help: t('ui.client-wizard.details.redirect-help-web-development'),
        placeholder: 'http://localhost:3000/callback',
      }
    : {
        help: t('ui.client-wizard.details.redirect-help-web'),
        placeholder: 'https://app.example.com/callback',
      };
}

/** The example in the empty key set URL field: a URL, not words to translate. */
const JWKS_PLACEHOLDER = 'https://app.example.com/.well-known/jwks.json';

const FIELD_CLASS =
  'rounded-control border-input text-foreground flex w-full min-w-0 border bg-transparent px-3 py-2 text-base md:text-sm placeholder:text-muted-foreground focus-visible:border-ring aria-invalid:border-destructive aria-invalid:focus-visible:outline-destructive';

const CHOICE_CLASS =
  'rounded-control border-border has-[:checked]:border-primary grid cursor-pointer grid-cols-[auto_1fr] content-start items-start gap-x-3 gap-y-1 border p-3';

/** The steps, the current one marked, as a list a screen reader names. */
export function WizardSteps({
  current,
  steps,
}: {
  current: StepName;
  steps: readonly StepName[];
}) {
  const { t } = useTranslator();
  return (
    <ol
      aria-label={t('ui.client-wizard.steps.label')}
      className="flex flex-wrap gap-x-4 gap-y-1"
    >
      {steps.map((step, index) => (
        <li
          key={step}
          aria-current={step === current ? 'step' : undefined}
          className={cn(
            'text-sm',
            step === current
              ? 'text-foreground font-semibold'
              : 'text-muted-foreground'
          )}
        >
          {index + 1}. {stepLabel(t, step)}
        </li>
      ))}
    </ol>
  );
}

/** A step: a section named by its heading, which takes the focus when the step opens. */
function Step({
  title,
  headingRef,
  children,
}: {
  title: string;
  headingRef?: Ref<HTMLHeadingElement>;
  children: ReactNode;
}) {
  const id = useId();
  // Contained inline: a snippet's longest line scrolls inside the step, and never sets the width
  // of what holds it (a grid's auto column, a dialog), so the page keeps a phone's width.
  return (
    <section
      aria-labelledby={id}
      className="flex flex-col gap-6 [contain:inline-size]"
    >
      <Heading
        level={2}
        id={id}
        ref={headingRef}
        tabIndex={-1}
        className="text-2xl"
      >
        {title}
      </Heading>
      {children}
    </section>
  );
}

function Actions({ children }: { children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-end gap-3">
      {children}
    </div>
  );
}

export interface AppTypeStepProps {
  readonly selected?: AppType;
  /** Shown when Continue was pressed with nothing chosen. */
  readonly missing?: boolean;
  readonly links: Pick<AddAppLinks, 'clients' | 'advanced'>;
  readonly onSelect: (type: AppType) => void;
  readonly onContinue: () => void;
  readonly headingRef?: Ref<HTMLHeadingElement>;
}

/** Step 1: what is being built. Each answer is a radio button with what it means. */
export function AppTypeStep({
  selected,
  missing = false,
  links,
  onSelect,
  onContinue,
  headingRef,
}: AppTypeStepProps) {
  const { t } = useTranslator();
  const errorId = useId();
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    onContinue();
  }
  return (
    <Step title={t('ui.client-wizard.type.heading')} headingRef={headingRef}>
      <form onSubmit={submit} noValidate className="flex flex-col gap-6">
        <fieldset
          className="flex flex-col gap-3"
          aria-describedby={missing ? errorId : undefined}
          aria-invalid={missing || undefined}
        >
          <legend className="text-body mb-3 text-sm">
            {t('ui.client-wizard.type.legend')}
          </legend>
          {missing ? (
            <p id={errorId} role="alert" className="text-destructive text-sm">
              {t('ui.client-wizard.type.missing')}
            </p>
          ) : null}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {APP_TYPES.map((type) => (
              <label key={type} className={CHOICE_CLASS}>
                <input
                  type="radio"
                  name="app-type"
                  value={type}
                  checked={selected === type}
                  onChange={() => onSelect(type)}
                  className="row-span-2 mt-1"
                />
                <span className="text-foreground text-sm font-semibold">
                  {typeTitle(t, type)}
                </span>
                <span className="text-muted-foreground col-start-2 text-sm">
                  {typeDescription(t, type)}
                </span>
              </label>
            ))}
          </div>
        </fieldset>
        <Text size="sm" tone="muted">
          {t('ui.client-wizard.type.advanced-intro')}{' '}
          <Link href={links.advanced}>
            {t('ui.client-wizard.type.advanced')}
          </Link>
        </Text>
        <Actions>
          <a
            href={links.clients}
            className={buttonVariants({ variant: 'outline' })}
          >
            {t('ui.client-wizard.cancel')}
          </a>
          <Button type="submit">{t('ui.client-wizard.continue')}</Button>
        </Actions>
      </form>
    </Step>
  );
}

/** A text field with its label, help and problem, the problem tied to the field. */
function Field({
  id,
  label,
  help,
  problem,
  children,
}: {
  id: string;
  label: string;
  help?: string;
  problem?: string;
  children: (described: {
    'aria-describedby'?: string;
    'aria-invalid'?: true;
  }) => ReactNode;
}) {
  const helpId = `${id}-help`;
  const problemId = `${id}-problem`;
  const describedBy = [
    problem ? problemId : undefined,
    help ? helpId : undefined,
  ]
    .filter((value) => value !== undefined)
    .join(' ');
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      {children({
        ...(describedBy === '' ? {} : { 'aria-describedby': describedBy }),
        ...(problem ? { 'aria-invalid': true } : {}),
      })}
      {problem ? (
        <p id={problemId} className="text-destructive text-sm">
          {problem}
        </p>
      ) : null}
      {help ? (
        <p id={helpId} className="text-muted-foreground text-sm">
          {help}
        </p>
      ) : null}
    </div>
  );
}

export interface AppDetailsStepProps {
  readonly type: AppType;
  readonly host: AppHost;
  readonly details: AppDetails;
  readonly problems?: readonly DetailsProblem[];
  readonly onChange: (details: AppDetails) => void;
  /** Switches to a web app with a backend, from the single-page app's BFF note. */
  readonly onChooseBackend?: () => void;
  readonly onBack: () => void;
  readonly onContinue: () => void;
  readonly headingRef?: Ref<HTMLHeadingElement>;
}

/** Step 2: the client's details, set from the answer's defaults, with only what the host allows. */
export function AppDetailsStep({
  type,
  host,
  details,
  problems = [],
  onChange,
  onChooseBackend,
  onBack,
  onContinue,
  headingRef,
}: AppDetailsStepProps) {
  const { t } = useTranslator();
  const id = useId();
  const profile = profileOf(type);
  if (profile === null) return null;
  const environment = environmentOf(details, host);
  const method = authMethodOf(type, details);
  const problemOf = (field: DetailsField): string | undefined => {
    const problem = problems.find((candidate) => candidate.field === field);
    return problem === undefined ? undefined : problemMessage(t, problem);
  };
  const set = (change: Partial<AppDetails>) =>
    onChange({ ...details, ...change });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    onContinue();
  }
  const redirect = redirectHelp(t, profile.redirectForm, environment);

  return (
    <Step title={t('ui.client-wizard.details.heading')} headingRef={headingRef}>
      <Text size="sm">
        {t('ui.client-wizard.details.chosen', { type: typeTitle(t, type) })}
      </Text>
      {profile.bffNote ? (
        <Alert variant="info" title={t('ui.client-wizard.details.bff-title')}>
          <p>{t('ui.client-wizard.details.bff')}</p>
          {onChooseBackend ? (
            <p>
              <Button
                type="button"
                variant="link"
                className="justify-start text-start"
                onClick={onChooseBackend}
              >
                {t('ui.client-wizard.details.bff-switch')}
              </Button>
            </p>
          ) : null}
        </Alert>
      ) : null}
      <form onSubmit={submit} noValidate className="flex flex-col gap-5">
        <Field
          id={`${id}-name`}
          label={t('ui.client-wizard.details.name')}
          problem={problemOf('name')}
        >
          {(described) => (
            <Input
              id={`${id}-name`}
              name="name"
              autoComplete="off"
              required
              value={details.name}
              onChange={(event) => set({ name: event.target.value })}
              {...described}
            />
          )}
        </Field>
        <Field
          id={`${id}-description`}
          label={t('ui.client-wizard.details.description')}
          help={t('ui.client-wizard.details.description-help')}
          problem={problemOf('description')}
        >
          {(described) => (
            <Input
              id={`${id}-description`}
              name="description"
              autoComplete="off"
              value={details.description}
              onChange={(event) => set({ description: event.target.value })}
              {...described}
            />
          )}
        </Field>

        {host.environments.length > 1 ? (
          <fieldset className="flex flex-col gap-2">
            <legend className="text-body mb-2 text-sm font-medium">
              {t('ui.client-wizard.details.environment')}
            </legend>
            {host.environments.map((option) => (
              <label key={option} className={CHOICE_CLASS}>
                <input
                  type="radio"
                  name="environment"
                  value={option}
                  checked={environment === option}
                  onChange={() => set({ environment: option })}
                  className="row-span-2 mt-1"
                />
                <span className="text-foreground text-sm font-semibold">
                  {environmentLabel(t, option)}
                </span>
                <span className="text-muted-foreground col-start-2 text-sm">
                  {environmentDescription(t, option)}
                </span>
              </label>
            ))}
          </fieldset>
        ) : (
          <Text size="sm">
            {t('ui.client-wizard.details.environment-fixed', {
              environment: environmentLabel(t, environment),
            })}
          </Text>
        )}

        {profile.redirectForm === 'none' ? (
          <Text size="sm">{t('ui.client-wizard.details.no-redirect')}</Text>
        ) : (
          <Field
            id={`${id}-redirect-uris`}
            label={t('ui.client-wizard.details.redirect-uris')}
            help={redirect.help}
            problem={problemOf('redirectUris')}
          >
            {(described) => (
              <textarea
                id={`${id}-redirect-uris`}
                name="redirectUris"
                rows={3}
                spellCheck={false}
                autoCapitalize="off"
                placeholder={redirect.placeholder}
                value={details.redirectUris}
                onChange={(event) => set({ redirectUris: event.target.value })}
                className={FIELD_CLASS}
                {...described}
              />
            )}
          </Field>
        )}

        <Field
          id={`${id}-scopes`}
          label={t('ui.client-wizard.details.scopes')}
          help={
            profile.redirectForm === 'none'
              ? t('ui.client-wizard.details.scopes-help-machine')
              : t('ui.client-wizard.details.scopes-help')
          }
          problem={problemOf('scopes')}
        >
          {(described) => (
            <Input
              id={`${id}-scopes`}
              name="scopes"
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="off"
              value={details.scopes}
              onChange={(event) => set({ scopes: event.target.value })}
              {...described}
            />
          )}
        </Field>

        {profile.authMethods.length > 1 ? (
          <fieldset className="flex flex-col gap-2">
            <legend className="text-body mb-2 text-sm font-medium">
              {t('ui.client-wizard.details.method')}
            </legend>
            {profile.authMethods.map((option) => (
              <label key={option} className={CHOICE_CLASS}>
                <input
                  type="radio"
                  name="authMethod"
                  value={option}
                  checked={method === option}
                  onChange={() => set({ authMethod: option })}
                  className="mt-1"
                />
                <span className="text-foreground text-sm">
                  {methodLabel(t, option)}
                </span>
              </label>
            ))}
          </fieldset>
        ) : (
          <Text size="sm">
            {method === 'private_key_jwt'
              ? t('ui.client-wizard.details.method-key-only')
              : t('ui.client-wizard.details.method-public')}
          </Text>
        )}

        {keysAsked(type, details, host) ? (
          <Field
            id={`${id}-jwks-uri`}
            label={t('ui.client-wizard.details.jwks-uri')}
            help={t('ui.client-wizard.details.jwks-uri-help')}
            problem={problemOf('jwksUri')}
          >
            {(described) => (
              <Input
                id={`${id}-jwks-uri`}
                name="jwksUri"
                type="url"
                autoComplete="off"
                spellCheck={false}
                placeholder={JWKS_PLACEHOLDER}
                value={details.jwksUri}
                onChange={(event) => set({ jwksUri: event.target.value })}
                {...described}
              />
            )}
          </Field>
        ) : null}

        {host.setsDpop ? (
          <label className="grid grid-cols-[auto_1fr] items-start gap-x-3 gap-y-1">
            <input
              type="checkbox"
              name="dpop"
              checked={details.dpop}
              onChange={(event) => set({ dpop: event.target.checked })}
              className="row-span-2 mt-1"
            />
            <span className="text-foreground text-sm font-medium">
              {t('ui.client-wizard.details.dpop')}
            </span>
            <span className="text-muted-foreground col-start-2 text-sm">
              {t('ui.client-wizard.details.dpop-help')}
            </span>
          </label>
        ) : null}

        <Actions>
          <Button type="button" variant="outline" onClick={onBack}>
            {t('ui.client-wizard.back')}
          </Button>
          <Button type="submit">{t('ui.client-wizard.continue')}</Button>
        </Actions>
      </form>
    </Step>
  );
}

/** The settings the realm's admin sets for the client, as a note, or nothing when there are none. */
function AdminNote({
  settings,
  title,
}: {
  settings: readonly AdminSetting[];
  title: string;
}) {
  const { t } = useTranslator();
  if (settings.length === 0) return null;
  return (
    <Alert variant="info" title={title}>
      <ul className="list-disc ps-5">
        {settings.map((setting) => (
          <li key={setting}>{adminSettingLabel(t, setting)}</li>
        ))}
      </ul>
    </Alert>
  );
}

function ListValue({
  items,
  empty,
}: {
  items: readonly string[];
  empty: string;
}) {
  if (items.length === 0) return <>{empty}</>;
  return (
    <ul className="flex flex-col gap-1">
      {items.map((item) => (
        <li key={item} className="font-mono wrap-anywhere">
          {item}
        </li>
      ))}
    </ul>
  );
}

export interface AppReviewStepProps {
  readonly plan: ClientPlan;
  readonly busy?: boolean;
  /** Why the server refused the create. */
  readonly error?: string;
  /**
   * The client may exist: why nobody can tell, and the client list, which is then the only way on
   * from this step, so no one creates the client twice.
   */
  readonly mayExist?: { readonly message: string; readonly clients: string };
  readonly onBack: () => void;
  readonly onCreate: () => void;
  readonly headingRef?: Ref<HTMLHeadingElement>;
}

/** Step 3: the client the answer makes, in words, before it is created. */
export function AppReviewStep({
  plan,
  busy = false,
  error,
  mayExist,
  onBack,
  onCreate,
  headingRef,
}: AppReviewStepProps) {
  const { t } = useTranslator();
  const profile = profileOf(plan.type);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    onCreate();
  }
  const signsUsersIn = plan.grantTypes.includes('authorization_code');
  return (
    <Step title={t('ui.client-wizard.review.heading')} headingRef={headingRef}>
      {error ? (
        <Alert variant="error" title={t('ui.client-wizard.review.failed')}>
          <p>{error}</p>
        </Alert>
      ) : null}
      {mayExist ? (
        <Alert variant="warning" title={t('ui.client-wizard.review.may-exist')}>
          <p>{mayExist.message}</p>
        </Alert>
      ) : null}
      <KeyValueList
        aria-label={t('ui.client-wizard.review.heading')}
        items={[
          {
            key: 'type',
            label: t('ui.client-wizard.review.type'),
            value: typeTitle(t, plan.type),
          },
          {
            key: 'name',
            label: t('ui.client-wizard.details.name'),
            value: plan.name,
          },
          ...(plan.description === null
            ? []
            : [
                {
                  key: 'description',
                  label: t('ui.client-wizard.details.description'),
                  value: plan.description,
                },
              ]),
          {
            key: 'kind',
            label: t('ui.client-wizard.review.kind'),
            value:
              profile?.kind === 'public'
                ? t('ui.client-wizard.review.kind-public')
                : t('ui.client-wizard.review.kind-confidential'),
          },
          {
            key: 'method',
            label: t('ui.client-wizard.details.method'),
            value: methodLabel(t, plan.tokenEndpointAuthMethod),
          },
          {
            key: 'grants',
            label: t('ui.client-wizard.review.grants'),
            value: (
              <ul className="flex flex-col gap-1">
                {plan.grantTypes.map((grant) => (
                  <li key={grant}>{grantLabel(t, grant)}</li>
                ))}
              </ul>
            ),
          },
          {
            key: 'redirect-uris',
            label: t('ui.client-wizard.details.redirect-uris'),
            value: (
              <ListValue
                items={plan.redirectUris}
                empty={t('ui.client-wizard.review.no-redirect')}
              />
            ),
          },
          {
            key: 'pkce',
            label: t('ui.client-wizard.review.pkce'),
            value: signsUsersIn
              ? t('ui.client-wizard.review.pkce-required')
              : t('ui.client-wizard.review.pkce-unused'),
          },
          {
            key: 'dpop',
            label: t('ui.client-wizard.review.dpop'),
            value: plan.dpopBoundAccessTokens
              ? t('ui.client-wizard.review.dpop-on')
              : plan.forTheAdmin.includes('dpop')
                ? t('ui.client-wizard.review.dpop-admin')
                : t('ui.client-wizard.review.dpop-off'),
          },
          {
            key: 'environment',
            label: t('ui.client-wizard.details.environment'),
            value: environmentLabel(t, plan.environment),
          },
          {
            key: 'scopes',
            label: t('ui.client-wizard.details.scopes'),
            value: (
              <ListValue
                items={plan.scopes}
                empty={t('ui.client-wizard.review.no-scopes')}
              />
            ),
          },
          ...(plan.jwksUri === null
            ? []
            : [
                {
                  key: 'jwks-uri',
                  label: t('ui.client-wizard.details.jwks-uri'),
                  value: plan.jwksUri,
                  mono: true,
                },
              ]),
        ]}
      />
      <AdminNote
        settings={plan.forTheAdmin}
        title={t('ui.client-wizard.admin.title')}
      />
      {mayExist ? (
        <Actions>
          <a
            href={mayExist.clients}
            className={buttonVariants({ variant: 'default' })}
          >
            {t('ui.client-wizard.review.clients')}
          </a>
        </Actions>
      ) : (
        <form onSubmit={submit}>
          <Actions>
            <Button
              type="button"
              variant="outline"
              onClick={onBack}
              disabled={busy}
            >
              {t('ui.client-wizard.back')}
            </Button>
            <Button type="submit" loading={busy}>
              {busy
                ? t('ui.client-wizard.review.creating')
                : t('ui.client-wizard.review.create')}
            </Button>
          </Actions>
        </form>
      )}
    </Step>
  );
}

/** The snippets of the last step: install, code and guide for each. */
function Snippets({
  type,
  values,
}: {
  type: AppType;
  values: Parameters<typeof snippetsForApp>[1];
}) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6">
      {snippetsForApp(type, values).map((snippet) => (
        <div key={snippet.id} className="flex flex-col gap-3">
          {snippet.install !== undefined &&
          snippet.packageName !== undefined ? (
            <CopyField
              label={t('ui.sdk-snippet.install', {
                package: snippet.packageName,
              })}
              value={snippet.install}
            />
          ) : null}
          <CopyField
            label={
              snippet.packageName === undefined
                ? t('ui.client-wizard.created.code')
                : t('ui.sdk-snippet.code', { package: snippet.packageName })
            }
            value={snippet.code}
            multiline
          />
          <Text size="sm">
            <Link href={snippet.guide} target="_blank">
              {t('ui.client-wizard.created.guide')}
            </Link>
          </Text>
        </div>
      ))}
    </div>
  );
}

export interface AppCreatedStepProps {
  readonly plan: ClientPlan;
  readonly client: CreatedClient;
  /** The realm's issuer, for the snippet. */
  readonly issuer?: string;
  readonly links: Pick<AddAppLinks, 'clients' | 'client'>;
  /** The secret was shown and is gone: the page was left, and the browser brought it back. */
  readonly secretGone?: boolean;
  readonly headingRef?: Ref<HTMLHeadingElement>;
}

/**
 * Step 4: the client, its secret once when it authenticates with one, and the code that uses it.
 * The secret is a prop and is never stored: when the page leaves this step, it is gone.
 */
export function AppCreatedStep({
  plan,
  client,
  issuer,
  links,
  secretGone = false,
  headingRef,
}: AppCreatedStepProps) {
  const { t, rich } = useTranslator();
  const codeId = useId();
  const secret = showsSecret(plan) ? client.clientSecret : undefined;
  return (
    <Step
      title={t('ui.client-wizard.created.heading', { app: client.name })}
      headingRef={headingRef}
    >
      <CopyField
        label={t('ui.secret-reveal.client-id')}
        value={client.clientId}
      />
      {secret !== undefined ? (
        <>
          <Alert variant="warning">
            <p>
              {rich('ui.secret-reveal.warning', {
                strong: (chunks) => <strong>{chunks}</strong>,
              })}
            </p>
          </Alert>
          <CopyField
            label={t('ui.secret-reveal.client-secret')}
            value={secret}
          />
        </>
      ) : (
        <Text size="sm">
          {plan.tokenEndpointAuthMethod === 'none'
            ? t('ui.client-wizard.created.public')
            : !isSecretMethod(plan.tokenEndpointAuthMethod)
              ? t('ui.client-wizard.created.key')
              : secretGone
                ? t('ui.client-wizard.created.secret-gone')
                : t('ui.client-wizard.created.secret-elsewhere')}
        </Text>
      )}
      <AdminNote
        settings={plan.forTheAdmin}
        title={t('ui.client-wizard.admin.before-use')}
      />
      <section aria-labelledby={codeId} className="flex flex-col gap-4">
        <Heading level={3} id={codeId} className="text-xl">
          {t('ui.client-wizard.created.next')}
        </Heading>
        <Snippets
          type={plan.type}
          values={{
            issuer,
            clientId: client.clientId,
            authMethod: plan.tokenEndpointAuthMethod,
            redirectUri: plan.redirectUris[0],
            scopes: plan.scopes,
          }}
        />
      </section>
      <Actions>
        <a
          href={links.clients}
          className={buttonVariants({ variant: 'outline' })}
        >
          {t('ui.client-wizard.created.clients')}
        </a>
        <a
          href={links.client(client.id)}
          className={buttonVariants({ variant: 'default' })}
        >
          {t('ui.client-wizard.created.open', { app: client.name })}
        </a>
      </Actions>
    </Step>
  );
}

export interface ResourceServerStepProps {
  readonly issuer?: string;
  readonly links: Pick<AddAppLinks, 'resourceServer'>;
  readonly onBack: () => void;
  readonly headingRef?: Ref<HTMLHeadingElement>;
}

/**
 * The MCP server's answer: no client. An MCP server accepts tokens and asks for none, so it is
 * registered as a resource server (DEV-03); until the surface has that registration, the guide
 * shows the way.
 */
export function ResourceServerStep({
  issuer,
  links,
  onBack,
  headingRef,
}: ResourceServerStepProps) {
  const { t } = useTranslator();
  return (
    <Step
      title={t('ui.client-wizard.resource-server.heading')}
      headingRef={headingRef}
    >
      <Text size="sm">{t('ui.client-wizard.resource-server.explanation')}</Text>
      {links.resourceServer === undefined ? (
        <Text size="sm">
          {t('ui.client-wizard.resource-server.not-yet')}{' '}
          <Link
            href="https://docs.qauth.dev/integrate/mcp-quickstart/"
            target="_blank"
          >
            {t('ui.client-wizard.resource-server.quickstart')}
          </Link>
        </Text>
      ) : null}
      <Snippets type="mcp-server" values={{ issuer }} />
      <Actions>
        <Button type="button" variant="outline" onClick={onBack}>
          {t('ui.client-wizard.back')}
        </Button>
        {links.resourceServer === undefined ? null : (
          <a
            href={links.resourceServer}
            className={buttonVariants({ variant: 'default' })}
          >
            {t('ui.client-wizard.resource-server.register')}
          </a>
        )}
      </Actions>
    </Step>
  );
}

export interface AddAppWizardProps {
  /** What the surface lets the person set, within the realm's environment ceiling. */
  readonly host: AppHost;
  /** Creates the client; the wizard never stores what it answers. One that throws gave no answer. */
  readonly create: (plan: ClientPlan) => Promise<CreateOutcome>;
  readonly links: AddAppLinks;
  /** The realm's issuer, for the snippets. */
  readonly issuer?: string;
  /** The answer to start from, such as a `?type=` query value: the wizard opens at its details. */
  readonly initialType?: AppType;
}

type WizardState =
  | {
      readonly step: 'type';
      readonly type?: AppType;
      readonly missing: boolean;
    }
  | { readonly step: 'details'; readonly type: AppType }
  | {
      readonly step: 'review';
      readonly type: AppType;
      readonly plan: ClientPlan;
      /** The client may exist, and why nobody can tell. */
      readonly mayExist?: string;
    }
  | {
      readonly step: 'created';
      readonly type: AppType;
      readonly plan: ClientPlan;
      readonly client: CreatedClient;
      readonly secretGone?: boolean;
    };

function startOf(type: AppType | undefined): WizardState {
  return type === undefined
    ? { step: 'type', missing: false }
    : { step: 'details', type };
}

/**
 * The type-first add-app wizard (#603, ADR-020 §3 and §5 criterion 9): what is being built, the
 * client's details with that answer's defaults, a review, then the client, its secret once and
 * the code that uses it. An MCP server's answer leads to the resource server registration
 * instead. The developer portal and the admin console show the same wizard, each with its own
 * {@link AppHost} and `create`.
 *
 * A create that nobody can tell the end of ({@link CreateOutcome}, `mayExist`) ends the wizard on
 * its review, which leads to the client list and offers no second create.
 *
 * **Keyboard:** every control is a native radio button, field, checkbox, button or link. Each
 * step's heading takes the focus when the step opens; a refused field takes it after Continue.
 */
export function AddAppWizard({
  host,
  create,
  links,
  issuer,
  initialType,
}: AddAppWizardProps) {
  const { t } = useTranslator();
  const [state, setState] = useState<WizardState>(() => startOf(initialType));
  const [details, setDetails] = useState<AppDetails>(() =>
    detailsFor(initialType ?? 'web', host)
  );
  // The answer the details were set up for: another answer starts from its own defaults.
  const [detailsType, setDetailsType] = useState<AppType | undefined>(
    initialType
  );
  const [problems, setProblems] = useState<readonly DetailsProblem[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const heading = useRef<HTMLHeadingElement>(null);
  const opened = useRef(false);
  // Picking an answer on the first step is no new step: the focus stays on the answer.
  // A review whose client may exist is: the button that had the focus is gone.
  const stepKey =
    state.step === 'type'
      ? 'type'
      : state.step === 'review' && state.mayExist !== undefined
        ? 'may-exist'
        : `${state.step}:${state.type}`;

  useEffect(() => {
    // Not on the first render: the page's own heading leads there.
    if (!opened.current) {
      opened.current = true;
      return;
    }
    heading.current?.focus();
  }, [stepKey]);

  useEffect(() => {
    // The secret is shown once. A page the browser keeps to bring back on Back (its back/forward
    // cache) keeps what it shows, so the secret is taken off it as the page is left, before the
    // browser keeps it: Back after "Open", or after signing out, shows no secret.
    function forgetSecret() {
      flushSync(() =>
        setState((current) =>
          current.step === 'created' &&
          current.client.clientSecret !== undefined
            ? {
                ...current,
                client: { ...current.client, clientSecret: undefined },
                secretGone: true,
              }
            : current
        )
      );
    }
    window.addEventListener('pagehide', forgetSecret);
    return () => window.removeEventListener('pagehide', forgetSecret);
  }, []);

  useEffect(() => {
    if (problems.length === 0) return;
    const first = document.querySelector<HTMLElement>(
      '[data-qauth-wizard] [aria-invalid="true"]'
    );
    first?.focus();
  }, [problems]);

  function choose(type: AppType) {
    if (state.step !== 'type') return;
    setState({ step: 'type', type, missing: false });
  }

  function openDetails(type: AppType) {
    // A new answer starts from its own defaults; the name and description typed so far stay.
    if (detailsType !== type) {
      setDetails((previous) => ({
        ...detailsFor(type, host),
        name: previous.name,
        description: previous.description,
      }));
      setDetailsType(type);
    }
    setProblems([]);
    setState({ step: 'details', type });
  }

  async function submitPlan(plan: ClientPlan) {
    setBusy(true);
    setError(undefined);
    // A create that throws (a lost connection, a server that failed) gave no answer.
    const outcome = await create(plan).catch((): CreateOutcome => ({
      ok: false,
      mayExist: true,
    }));
    setBusy(false);
    if (outcome.ok) {
      setState({
        step: 'created',
        type: plan.type,
        plan,
        client: outcome.client,
      });
    } else if (outcome.mayExist) {
      setState({
        step: 'review',
        type: plan.type,
        plan,
        mayExist: outcome.message ?? t('ui.client-wizard.review.unanswered'),
      });
    } else {
      setError(outcome.message);
    }
  }

  const steps: readonly StepName[] = ['type', 'details', 'review', 'created'];
  let body: ReactNode;
  if (state.step === 'type') {
    body = (
      <AppTypeStep
        selected={state.type}
        missing={state.missing}
        links={links}
        onSelect={choose}
        onContinue={() =>
          state.type === undefined
            ? setState({ step: 'type', missing: true })
            : openDetails(state.type)
        }
        headingRef={heading}
      />
    );
  } else if (state.step === 'details' && state.type === 'mcp-server') {
    body = (
      <ResourceServerStep
        issuer={issuer}
        links={links}
        onBack={() =>
          setState({ step: 'type', type: 'mcp-server', missing: false })
        }
        headingRef={heading}
      />
    );
  } else if (state.step === 'details') {
    const type = state.type;
    body = (
      <AppDetailsStep
        type={type}
        host={host}
        details={details}
        problems={problems}
        onChange={setDetails}
        onChooseBackend={() => openDetails('web')}
        onBack={() => setState({ step: 'type', type, missing: false })}
        onContinue={() => {
          const found = detailsProblems(type, details, host);
          setProblems(found);
          const plan =
            found.length === 0 ? planOf(type, details, host) : undefined;
          if (plan !== undefined) {
            setError(undefined);
            setState({ step: 'review', type, plan });
          }
        }}
        headingRef={heading}
      />
    );
  } else if (state.step === 'review') {
    const { type, plan, mayExist } = state;
    body = (
      <AppReviewStep
        plan={plan}
        busy={busy}
        error={error}
        {...(mayExist === undefined
          ? {}
          : { mayExist: { message: mayExist, clients: links.clients } })}
        onBack={() => setState({ step: 'details', type })}
        onCreate={() => void submitPlan(plan)}
        headingRef={heading}
      />
    );
  } else {
    body = (
      <AppCreatedStep
        plan={state.plan}
        client={state.client}
        issuer={issuer}
        links={links}
        secretGone={state.secretGone}
        headingRef={heading}
      />
    );
  }

  return (
    <div data-qauth-wizard="" className="flex flex-col gap-6">
      <WizardSteps
        current={state.step}
        steps={
          state.step === 'details' && state.type === 'mcp-server'
            ? ['type', 'details']
            : steps
        }
      />
      {body}
    </div>
  );
}

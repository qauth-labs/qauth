import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Heading,
  Input,
  Link,
  type SettingControlProps,
  type SettingMetadata,
  SettingRow,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ChangePreviewData } from '@qauth-labs/ui/interactive';
import { type FormEvent, type ReactNode, useId, useState } from 'react';

import {
  type AdvertisedGrants,
  type ClientEnvironment,
  type ClientKind,
  type ClientStatus,
  DEVICE_CODE_GRANT,
  ENVIRONMENTS,
  JWT_BEARER_GRANT,
  realmAccessLifetime,
  type RealmClientLimits,
  stricterEnvironment,
  TOKEN_EXCHANGE_GRANT,
} from '../server/clients';
import { publicKeysOf } from './public-keys';
import { FIELD_CLASS } from './realm-policy';

/**
 * THE CLIENT SCREENS' PARTS (#701, ADR-020 §3): the fields of a client as the
 * Settings, Access and Credentials tabs show them, each with its explanation,
 * its docs link and its mark when it differs from its default (ADR-020 §5,
 * criterion 2), the patch a form's change makes, and the names of a client's
 * kind, status and environment.
 *
 * A form checks what the realm holds a client to before it asks anything: a
 * token lifetime longer than the realm's is refused in the form, and no
 * preview is asked for (ADR-020 Appendix). The admin API checks it again.
 */

/** The page of one client. */
export const clientPath = (id: string) => `/clients/${encodeURIComponent(id)}`;

/** Where the operator guide explains a client's settings. */
const CLIENTS_DOCS = 'https://docs.qauth.dev/operate/clients/';
const ENVIRONMENT_DOCS =
  'https://docs.qauth.dev/operate/environment-authorization/';
const OAUTH_DOCS = 'https://docs.qauth.dev/integrate/oauth-flow/';
const AGENT_DOCS = 'https://docs.qauth.dev/integrate/agent-authorization/';
const FIRST_PARTY_DOCS = 'https://docs.qauth.dev/integrate/first-party-login/';
const SIGN_IN_POLICY_DOCS = `${CLIENTS_DOCS}#a-clients-own-sign-in-policy`;

/** A client field a tab edits, by the name the admin API gives it. */
export type ClientField =
  | 'name'
  | 'description'
  | 'verifiedDomain'
  | 'backchannelLogoutUri'
  | 'backchannelLogoutSessionRequired'
  | 'environment'
  | 'accessTokenLifespanSeconds'
  | 'refreshTokenLifespanSeconds'
  | 'idTokenSignedResponseAlg'
  | 'introspectionRateLimit'
  | 'signInPolicy.methods'
  | 'signInPolicy.mfa'
  | 'signInPolicy.passkeyFirst'
  | 'signInPolicy.stepUp.freshSignInSeconds'
  | 'redirectUris'
  | 'postLogoutRedirectUris'
  | 'grantTypes'
  | 'scopes'
  | 'clientCredentialsScopes'
  | 'requirePkce'
  | 'dpopBoundAccessTokens'
  | 'firstPartyProfile'
  | 'firstPartyReason'
  | 'firstPartyPolicy'
  | 'isAgent'
  | 'maxAgentMode'
  | 'spawnAllowlist'
  | 'registeredRights'
  | 'eventAudiences'
  | 'tokenEndpointAuthMethod'
  | 'jwksUri'
  | 'jwks';

/** Where docs.qauth.dev explains each field: every field has a link, which the type holds to. */
export const CLIENT_FIELD_DOCS: Readonly<Record<ClientField, string>> = {
  name: `${CLIENTS_DOCS}#change-a-client`,
  description: `${CLIENTS_DOCS}#change-a-client`,
  verifiedDomain: `${CLIENTS_DOCS}#change-a-client`,
  backchannelLogoutUri: `${OAUTH_DOCS}#back-channel-logout`,
  backchannelLogoutSessionRequired: `${OAUTH_DOCS}#back-channel-logout`,
  environment: ENVIRONMENT_DOCS,
  accessTokenLifespanSeconds: `${CLIENTS_DOCS}#token-lifetimes`,
  refreshTokenLifespanSeconds: `${CLIENTS_DOCS}#token-lifetimes`,
  idTokenSignedResponseAlg: `${OAUTH_DOCS}#choosing-the-algorithm-of-id-tokens-and-access-tokens`,
  introspectionRateLimit: `${CLIENTS_DOCS}#the-introspection-budget`,
  'signInPolicy.methods': SIGN_IN_POLICY_DOCS,
  'signInPolicy.mfa': SIGN_IN_POLICY_DOCS,
  'signInPolicy.passkeyFirst': SIGN_IN_POLICY_DOCS,
  'signInPolicy.stepUp.freshSignInSeconds': SIGN_IN_POLICY_DOCS,
  redirectUris: `${OAUTH_DOCS}#redirect-uri-matching`,
  postLogoutRedirectUris: `${OAUTH_DOCS}#rp-initiated-logout`,
  grantTypes: `${OAUTH_DOCS}#grant-types`,
  scopes: `${CLIENTS_DOCS}#change-a-client`,
  clientCredentialsScopes: `${OAUTH_DOCS}#client-credentials-machine-to-machine`,
  requirePkce: `${OAUTH_DOCS}#authorization-code--pkce-user-context`,
  dpopBoundAccessTokens: `${CLIENTS_DOCS}#change-a-client`,
  firstPartyProfile: FIRST_PARTY_DOCS,
  firstPartyReason: FIRST_PARTY_DOCS,
  firstPartyPolicy: `${FIRST_PARTY_DOCS}#settings`,
  isAgent: `${AGENT_DOCS}#1-agent-client-type-is_agent`,
  maxAgentMode: `${AGENT_DOCS}#3-scope-modes-readonly--admin--exec`,
  spawnAllowlist: `${CLIENTS_DOCS}#which-agents-an-agent-type-may-start`,
  registeredRights: `${CLIENTS_DOCS}#what-an-agent-type-may-ever-hold`,
  eventAudiences: `${CLIENTS_DOCS}#who-may-report-what-an-agent-did`,
  tokenEndpointAuthMethod: `${OAUTH_DOCS}#client-authentication-with-private_key_jwt-rfc-7523-22`,
  jwksUri: `${OAUTH_DOCS}#client-authentication-with-private_key_jwt-rfc-7523-22`,
  jwks: `${OAUTH_DOCS}#client-authentication-with-private_key_jwt-rfc-7523-22`,
};

/**
 * Each field's default, which a value is marked as differing from: what `null` gives it. A field
 * with none (the name, the grants, the method) is never marked.
 */
const FIELD_DEFAULTS: Partial<Readonly<Record<ClientField, unknown>>> = {
  description: null,
  verifiedDomain: null,
  backchannelLogoutUri: null,
  backchannelLogoutSessionRequired: false,
  environment: 'production',
  accessTokenLifespanSeconds: null,
  refreshTokenLifespanSeconds: null,
  idTokenSignedResponseAlg: null,
  introspectionRateLimit: null,
  postLogoutRedirectUris: [],
  clientCredentialsScopes: null,
  requirePkce: true,
  dpopBoundAccessTokens: false,
  firstPartyProfile: null,
  firstPartyReason: null,
  firstPartyPolicy: null,
  isAgent: false,
  maxAgentMode: null,
  spawnAllowlist: [],
  registeredRights: {},
  eventAudiences: [],
  jwksUri: null,
  jwks: null,
};

/**
 * A field's name, by its path; a member of the sign-in policy has its own, and any other path is
 * named by its first member. Each key is written out, so the catalog check reads it.
 */
export function useClientFieldLabel(): (path: string) => string | undefined {
  const { t } = useTranslator();
  return (path) => {
    const [field, member] = path.split('.');
    switch (
      field === 'signInPolicy' && member !== undefined
        ? `${field}.${member}`
        : field
    ) {
      case 'signInPolicy':
        return t('admin.clients.field.sign-in');
      case 'signInPolicy.methods':
        return t('admin.clients.field.sign-in-methods');
      case 'signInPolicy.mfa':
        return t('admin.clients.field.sign-in-mfa');
      case 'signInPolicy.passkeyFirst':
        return t('admin.clients.field.sign-in-passkey-first');
      case 'signInPolicy.stepUp':
        return t('admin.clients.field.sign-in-fresh');
      case 'name':
        return t('admin.clients.field.name');
      case 'description':
        return t('admin.clients.field.description');
      case 'verifiedDomain':
        return t('admin.clients.field.verified-domain');
      case 'backchannelLogoutUri':
        return t('admin.clients.field.logout-uri');
      case 'backchannelLogoutSessionRequired':
        return t('admin.clients.field.logout-session');
      case 'environment':
        return t('admin.clients.field.environment');
      case 'accessTokenLifespanSeconds':
        return t('admin.clients.field.access-lifetime');
      case 'refreshTokenLifespanSeconds':
        return t('admin.clients.field.refresh-lifetime');
      case 'idTokenSignedResponseAlg':
        return t('admin.clients.field.id-token-alg');
      case 'introspectionRateLimit':
        return t('admin.clients.field.introspection');
      case 'redirectUris':
        return t('admin.clients.field.redirect-uris');
      case 'postLogoutRedirectUris':
        return t('admin.clients.field.post-logout-uris');
      case 'grantTypes':
        return t('admin.clients.field.grants');
      case 'responseTypes':
        return t('admin.clients.field.response-types');
      case 'scopes':
        return t('admin.clients.field.scopes');
      case 'clientCredentialsScopes':
        return t('admin.clients.field.machine-scopes');
      case 'requirePkce':
        return t('admin.clients.field.pkce');
      case 'dpopBoundAccessTokens':
        return t('admin.clients.field.dpop');
      case 'firstPartyProfile':
        return t('admin.clients.field.first-party');
      case 'firstPartyReason':
        return t('admin.clients.field.first-party-reason');
      case 'firstPartyPolicy':
        return t('admin.clients.field.first-party-policy');
      case 'isAgent':
        return t('admin.clients.field.agent');
      case 'maxAgentMode':
        return t('admin.clients.field.agent-mode');
      case 'spawnAllowlist':
        return t('admin.clients.field.spawn-allowlist');
      case 'registeredRights':
        return t('admin.clients.field.registered-rights');
      case 'eventAudiences':
        return t('admin.clients.field.event-audiences');
      case 'tokenEndpointAuthMethod':
        return t('admin.clients.field.auth-method');
      case 'jwksUri':
        return t('admin.clients.field.jwks-uri');
      case 'jwks':
        return t('admin.clients.field.jwks');
      default:
        return undefined;
    }
  };
}

/** A field's one-sentence explanation. Each key is written out, so the catalog check reads it. */
function useClientFieldSummary(): (field: ClientField) => string {
  const { t } = useTranslator();
  return (field) => {
    switch (field) {
      case 'name':
        return t('admin.clients.summary.name');
      case 'description':
        return t('admin.clients.summary.description');
      case 'verifiedDomain':
        return t('admin.clients.summary.verified-domain');
      case 'backchannelLogoutUri':
        return t('admin.clients.summary.logout-uri');
      case 'backchannelLogoutSessionRequired':
        return t('admin.clients.summary.logout-session');
      case 'environment':
        return t('admin.clients.summary.environment');
      case 'accessTokenLifespanSeconds':
        return t('admin.clients.summary.access-lifetime');
      case 'refreshTokenLifespanSeconds':
        return t('admin.clients.summary.refresh-lifetime');
      case 'idTokenSignedResponseAlg':
        return t('admin.clients.summary.id-token-alg');
      case 'introspectionRateLimit':
        return t('admin.clients.summary.introspection');
      case 'signInPolicy.methods':
        return t('admin.clients.summary.sign-in-methods');
      case 'signInPolicy.mfa':
        return t('admin.clients.summary.sign-in-mfa');
      case 'signInPolicy.passkeyFirst':
        return t('admin.clients.summary.sign-in-passkey-first');
      case 'signInPolicy.stepUp.freshSignInSeconds':
        return t('admin.clients.summary.sign-in-fresh');
      case 'redirectUris':
        return t('admin.clients.summary.redirect-uris');
      case 'postLogoutRedirectUris':
        return t('admin.clients.summary.post-logout-uris');
      case 'grantTypes':
        return t('admin.clients.summary.grants');
      case 'scopes':
        return t('admin.clients.summary.scopes');
      case 'clientCredentialsScopes':
        return t('admin.clients.summary.machine-scopes');
      case 'requirePkce':
        return t('admin.clients.summary.pkce');
      case 'dpopBoundAccessTokens':
        return t('admin.clients.summary.dpop');
      case 'firstPartyProfile':
        return t('admin.clients.summary.first-party');
      case 'firstPartyReason':
        return t('admin.clients.summary.first-party-reason');
      case 'firstPartyPolicy':
        return t('admin.clients.summary.first-party-policy');
      case 'isAgent':
        return t('admin.clients.summary.agent');
      case 'maxAgentMode':
        return t('admin.clients.summary.agent-mode');
      case 'spawnAllowlist':
        return t('admin.clients.summary.spawn-allowlist');
      case 'registeredRights':
        return t('admin.clients.summary.registered-rights');
      case 'eventAudiences':
        return t('admin.clients.summary.event-audiences');
      case 'tokenEndpointAuthMethod':
        return t('admin.clients.summary.auth-method');
      case 'jwksUri':
        return t('admin.clients.summary.jwks-uri');
      case 'jwks':
        return t('admin.clients.summary.jwks');
    }
  };
}

/** A kind's name. */
export function useClientKindName(): (kind: ClientKind) => string {
  const { t } = useTranslator();
  return (kind) => {
    switch (kind) {
      case 'confidential':
        return t('admin.clients.kind.confidential');
      case 'public':
        return t('admin.clients.kind.public');
      case 'machine':
        return t('admin.clients.kind.machine');
      case 'agent':
        return t('admin.clients.kind.agent');
      case 'cimd':
        return t('admin.clients.kind.cimd');
    }
  };
}

/** A status's name. */
export function useClientStatusName(): (status: ClientStatus) => string {
  const { t } = useTranslator();
  return (status) => {
    switch (status) {
      case 'enabled':
        return t('admin.clients.status.enabled');
      case 'disabled':
        return t('admin.clients.status.disabled');
      case 'suspended':
        return t('admin.clients.status.suspended');
    }
  };
}

/** An environment's name. */
export function useEnvironmentName(): (
  environment: ClientEnvironment
) => string {
  const { t } = useTranslator();
  return (environment) => {
    switch (environment) {
      case 'development':
        return t('admin.clients.environment.development');
      case 'staging':
        return t('admin.clients.environment.staging');
      case 'production':
        return t('admin.clients.environment.production');
    }
  };
}

/** A grant type's name. */
export function useGrantName(): (grant: string) => string {
  const { t } = useTranslator();
  return (grant) => {
    switch (grant) {
      case 'authorization_code':
        return t('admin.clients.grant.code');
      case 'refresh_token':
        return t('admin.clients.grant.refresh');
      case 'client_credentials':
        return t('admin.clients.grant.client-credentials');
      case TOKEN_EXCHANGE_GRANT:
        return t('admin.clients.grant.token-exchange');
      case JWT_BEARER_GRANT:
        return t('admin.clients.grant.id-jag');
      case DEVICE_CODE_GRANT:
        return t('admin.clients.grant.device');
      default:
        return grant;
    }
  };
}

/** What the client's environment comes to under the realm's ceiling (ADR-008 §2). */
export function EffectiveEnvironment({
  environment,
  limits,
}: {
  readonly environment: ClientEnvironment;
  readonly limits: RealmClientLimits | null;
}) {
  const { t } = useTranslator();
  const name = useEnvironmentName();
  if (limits === null) return <>{name(environment)}</>;
  const effective = stricterEnvironment(environment, limits.ceiling);
  return (
    <span data-effective-environment={effective}>
      {effective === environment
        ? t('admin.clients.effective.same', { environment: name(effective) })
        : t('admin.clients.effective.ceiling', {
            environment: name(effective),
            declared: name(environment),
          })}
    </span>
  );
}

/** One field of a client form: {@link SettingRow}, with the field's explanation and docs link. */
export function ClientSettingRow({
  field,
  value,
  error,
  control,
}: {
  readonly field: ClientField;
  readonly value: unknown;
  readonly error?: string;
  readonly control: (props: SettingControlProps) => ReactNode;
}) {
  const { t } = useTranslator();
  const label = useClientFieldLabel();
  const summary = useClientFieldSummary();
  // What an unset value is called where "None" would mislead. A sign-in setting the client leaves
  // alone is the realm's: "None" would read as no MFA, or no method. An empty agent mode permits no
  // agent:* scope: "None" would read as no ceiling.
  const unset = field.startsWith('signInPolicy.')
    ? t('admin.clients.sign-in.default')
    : field === 'maxAgentMode'
      ? t('admin.clients.agent-mode.none')
      : undefined;
  const shown = unset === undefined ? value : (value ?? unset);
  const setting: SettingMetadata = {
    path: field,
    summary: summary(field),
    docs: CLIENT_FIELD_DOCS[field],
    default:
      unset ??
      (Object.hasOwn(FIELD_DEFAULTS, field) ? FIELD_DEFAULTS[field] : value),
    secret: false,
  };
  return (
    <SettingRow
      setting={setting}
      label={label(field) ?? field}
      value={shown}
      control={control}
      {...(error === undefined ? {} : { error })}
    />
  );
}

const CHECKBOX_CLASS = 'accent-primary mt-0.5 size-5 shrink-0';
const AREA_CLASS =
  'rounded-control border-input bg-background text-foreground min-h-24 w-full max-w-full border px-2 py-1 font-mono text-sm sm:max-w-xl disabled:opacity-60';

/** A text field of a form. */
export function TextControl({
  field,
  value,
  onChange,
  disabled,
  inputMode,
}: {
  readonly field: SettingControlProps;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly disabled: boolean;
  readonly inputMode?: 'numeric' | 'url';
}) {
  return (
    <Input
      id={field.id}
      aria-describedby={field['aria-describedby']}
      value={value}
      disabled={disabled}
      inputMode={inputMode}
      onChange={(event) => onChange(event.target.value)}
      className="sm:max-w-96"
    />
  );
}

/** A field of one entry a line. */
export function LinesControl({
  field,
  value,
  onChange,
  disabled,
}: {
  readonly field: SettingControlProps;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly disabled: boolean;
}) {
  return (
    <textarea
      id={field.id}
      aria-describedby={field['aria-describedby']}
      value={value}
      disabled={disabled}
      spellCheck={false}
      onChange={(event) => onChange(event.target.value)}
      className={AREA_CLASS}
    />
  );
}

/** A native select. */
export function SelectControl({
  field,
  value,
  onChange,
  disabled,
  options,
}: {
  readonly field: SettingControlProps;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly disabled: boolean;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
}) {
  return (
    <select
      id={field.id}
      aria-describedby={field['aria-describedby']}
      value={value}
      disabled={disabled}
      onChange={(event) => onChange(event.target.value)}
      className={FIELD_CLASS}
    >
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

/** One checkbox, the control of a switch. */
export function CheckControl({
  field,
  checked,
  onChange,
  disabled,
  children,
}: {
  readonly field: SettingControlProps;
  readonly checked: boolean;
  readonly onChange: (checked: boolean) => void;
  readonly disabled: boolean;
  readonly children: ReactNode;
}) {
  return (
    <div className="flex items-start gap-2">
      <input
        id={field.id}
        type="checkbox"
        aria-describedby={field['aria-describedby']}
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
        className={CHECKBOX_CLASS}
      />
      <label htmlFor={field.id} className="text-foreground text-sm">
        {children}
      </label>
    </div>
  );
}

/** Some of a few choices, a checkbox each. */
export function ChoicesControl({
  field,
  legend,
  chosen,
  onChange,
  disabled,
  options,
}: {
  readonly field: SettingControlProps;
  readonly legend: string;
  readonly chosen: readonly string[];
  readonly onChange: (chosen: string[]) => void;
  readonly disabled: boolean;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
}) {
  const id = useId();
  return (
    <fieldset
      id={field.id}
      aria-describedby={field['aria-describedby']}
      className="m-0 flex min-w-0 flex-col gap-2 border-0 p-0"
    >
      <legend className="sr-only">{legend}</legend>
      {options.map((option, index) => {
        const optionId = `${id}-${index}`;
        return (
          <div key={option.value} className="flex items-start gap-2">
            <input
              id={optionId}
              type="checkbox"
              value={option.value}
              checked={chosen.includes(option.value)}
              disabled={disabled}
              onChange={(event) =>
                onChange(
                  options
                    .map((candidate) => candidate.value)
                    .filter((value) =>
                      value === option.value
                        ? event.target.checked
                        : chosen.includes(value)
                    )
                )
              }
              className={CHECKBOX_CLASS}
            />
            <label htmlFor={optionId} className="text-foreground text-sm">
              {option.label}
            </label>
          </div>
        );
      })}
    </fieldset>
  );
}

/** The entries of a field of one entry a line, each once. */
export function linesIn(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0)
    ),
  ];
}

/** The scopes of a field of scopes, by spaces, commas or lines, each once. */
export function scopesIn(raw: string): string[] {
  return [...new Set(raw.split(/[\s,]+/).filter((scope) => scope.length > 0))];
}

/** Whether two values hold the same, a list by its entries in order. */
const sameValue = (a: unknown, b: unknown) =>
  JSON.stringify(a) === JSON.stringify(b);

/** A lifetime field's value: `null` for an empty field (the realm's), a whole number, or `NaN`. */
export function lifetimeIn(raw: string): number | null {
  const trimmed = raw.trim();
  if (trimmed === '') return null;
  return /^\d{1,9}$/.test(trimmed) ? Number(trimmed) : Number.NaN;
}

/** What the Settings tab edits. */
export interface SettingsDraft {
  readonly name: string;
  readonly description: string;
  readonly verifiedDomain: string;
  readonly backchannelLogoutUri: string;
  readonly backchannelLogoutSessionRequired: boolean;
  readonly environment: ClientEnvironment;
  readonly accessTokenLifespanSeconds: string;
  readonly refreshTokenLifespanSeconds: string;
  readonly idTokenSignedResponseAlg: string;
  readonly introspectionRateLimit: string;
}

export function settingsDraftOf(
  client: AdminSchemas.AdminClient
): SettingsDraft {
  return {
    name: client.name,
    description: client.description ?? '',
    verifiedDomain: client.verifiedDomain ?? '',
    backchannelLogoutUri: client.backchannelLogoutUri ?? '',
    backchannelLogoutSessionRequired: client.backchannelLogoutSessionRequired,
    environment: client.environment,
    accessTokenLifespanSeconds:
      client.accessTokenLifespanSeconds === null
        ? ''
        : String(client.accessTokenLifespanSeconds),
    refreshTokenLifespanSeconds:
      client.refreshTokenLifespanSeconds === null
        ? ''
        : String(client.refreshTokenLifespanSeconds),
    idTokenSignedResponseAlg: client.idTokenSignedResponseAlg ?? '',
    introspectionRateLimit:
      client.introspectionRateLimit === null
        ? ''
        : String(client.introspectionRateLimit),
  };
}

/** What a form of a client found wrong, by field. */
export type ClientFormErrors = Partial<Readonly<Record<ClientField, string>>>;

/** The reasons a form finds, as the form shows them. */
export type ClientFormProblem =
  | { readonly kind: 'required' }
  | { readonly kind: 'whole-number' }
  | { readonly kind: 'longer-than-realm'; readonly seconds: number }
  | { readonly kind: 'keys' }
  | { readonly kind: 'adapter-name' }
  | { readonly kind: 'adapter-twice'; readonly adapter: string };

/**
 * What the Settings tab's draft gets wrong before anything is asked (#701, ADR-020 Appendix): a
 * name left empty, a value that is no whole number, and a token lifetime longer than the realm's,
 * the access token's for the environment the client would run in. Without the realm's limits the
 * lifetimes are the admin API's to check.
 */
export function settingsProblemsOf(
  draft: SettingsDraft,
  limits: RealmClientLimits | null
): Partial<Record<ClientField, ClientFormProblem>> {
  const problems: Partial<Record<ClientField, ClientFormProblem>> = {};
  if (draft.name.trim() === '') problems.name = { kind: 'required' };
  const access = lifetimeIn(draft.accessTokenLifespanSeconds);
  const refresh = lifetimeIn(draft.refreshTokenLifespanSeconds);
  const budget = lifetimeIn(draft.introspectionRateLimit);
  if (access !== null && (Number.isNaN(access) || access < 1)) {
    problems.accessTokenLifespanSeconds = { kind: 'whole-number' };
  } else if (access !== null && limits !== null) {
    const realm = realmAccessLifetime(limits, draft.environment);
    if (access > realm) {
      problems.accessTokenLifespanSeconds = {
        kind: 'longer-than-realm',
        seconds: realm,
      };
    }
  }
  if (refresh !== null && (Number.isNaN(refresh) || refresh < 1)) {
    problems.refreshTokenLifespanSeconds = { kind: 'whole-number' };
  } else if (
    refresh !== null &&
    limits !== null &&
    refresh > limits.refreshTokenLifespanSeconds
  ) {
    problems.refreshTokenLifespanSeconds = {
      kind: 'longer-than-realm',
      seconds: limits.refreshTokenLifespanSeconds,
    };
  }
  if (budget !== null && (Number.isNaN(budget) || budget < 1)) {
    problems.introspectionRateLimit = { kind: 'whole-number' };
  }
  return problems;
}

/** The patch the Settings tab's draft makes: only what it changes. */
export function settingsPatchOf(
  client: AdminSchemas.AdminClient,
  draft: SettingsDraft
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  const text = (value: string) => (value.trim() === '' ? null : value.trim());
  const name = draft.name.trim();
  if (name !== client.name) patch['name'] = name;
  if (text(draft.description) !== client.description) {
    patch['description'] = text(draft.description);
  }
  if (text(draft.verifiedDomain) !== client.verifiedDomain) {
    patch['verifiedDomain'] = text(draft.verifiedDomain);
  }
  if (text(draft.backchannelLogoutUri) !== client.backchannelLogoutUri) {
    patch['backchannelLogoutUri'] = text(draft.backchannelLogoutUri);
  }
  if (
    draft.backchannelLogoutSessionRequired !==
    client.backchannelLogoutSessionRequired
  ) {
    patch['backchannelLogoutSessionRequired'] =
      draft.backchannelLogoutSessionRequired;
  }
  if (draft.environment !== client.environment)
    patch['environment'] = draft.environment;
  const access = lifetimeIn(draft.accessTokenLifespanSeconds);
  if (access !== client.accessTokenLifespanSeconds)
    patch['accessTokenLifespanSeconds'] = access;
  const refresh = lifetimeIn(draft.refreshTokenLifespanSeconds);
  if (refresh !== client.refreshTokenLifespanSeconds) {
    patch['refreshTokenLifespanSeconds'] = refresh;
  }
  const algorithm = text(draft.idTokenSignedResponseAlg);
  if (algorithm !== client.idTokenSignedResponseAlg) {
    patch['idTokenSignedResponseAlg'] = algorithm;
  }
  const budget = lifetimeIn(draft.introspectionRateLimit);
  if (budget !== client.introspectionRateLimit)
    patch['introspectionRateLimit'] = budget;
  return patch;
}

/** A form's reason as its field shows it. */
export function useProblemText(): (problem: ClientFormProblem) => string {
  const { t, formatNumber } = useTranslator();
  return (problem) => {
    switch (problem.kind) {
      case 'required':
        return t('admin.clients.problem.required');
      case 'whole-number':
        return t('admin.clients.problem.whole-number');
      case 'longer-than-realm':
        return t('admin.clients.problem.longer-than-realm', {
          seconds: formatNumber(problem.seconds),
        });
      case 'keys':
        return t('admin.clients.problem.keys');
      case 'adapter-name':
        return t('admin.clients.problem.adapter-name');
      case 'adapter-twice':
        return t('admin.clients.problem.adapter-twice', {
          adapter: problem.adapter,
        });
    }
  };
}

/** The ID token algorithms a client may name; the realm refuses one it does not sign with. */
const ID_TOKEN_ALGORITHMS = [
  'RS256',
  'ES384',
  'EdDSA',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
];

/** The frame of every client form: its fields, a note, and Review. */
export function ClientFormFrame({
  heading,
  body,
  children,
  locked,
  onSubmit,
}: {
  readonly heading: string;
  /** What the form holds, under its heading. */
  readonly body?: string;
  readonly children: ReactNode;
  readonly locked: boolean;
  readonly onSubmit: () => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <form
      aria-labelledby={headingId}
      noValidate
      onSubmit={(event: FormEvent) => {
        event.preventDefault();
        onSubmit();
      }}
      className="flex flex-col gap-2"
    >
      <Heading level={2} id={headingId}>
        {heading}
      </Heading>
      {body === undefined ? null : <Text>{body}</Text>}
      {children}
      <div className="pt-2">
        <Button type="submit" disabled={locked}>
          {t('admin.clients.review')}
        </Button>
      </div>
    </form>
  );
}

/**
 * The Settings tab's form: the name and description, the verified domain, the back-channel
 * logout URI, the environment with what it comes to under the realm's ceiling, the token
 * lifetimes within the realm's, the ID token algorithm and the introspection budget. Review
 * checks the draft first: `onReview` is not called while it finds anything wrong.
 */
export function ClientSettingsForm({
  client,
  limits,
  locked,
  onReview,
}: {
  readonly client: AdminSchemas.AdminClient;
  readonly limits: RealmClientLimits | null;
  readonly locked: boolean;
  /** Review the patch: `false` when it changes nothing. */
  readonly onReview: (patch: Record<string, unknown>) => boolean;
}) {
  const { t, formatNumber } = useTranslator();
  const environmentName = useEnvironmentName();
  const problemText = useProblemText();
  const [draft, setDraft] = useState<SettingsDraft>(() =>
    settingsDraftOf(client)
  );
  const [problems, setProblems] = useState<
    Partial<Record<ClientField, ClientFormProblem>>
  >({});
  const [unchanged, setUnchanged] = useState(false);
  const set = <K extends keyof SettingsDraft>(
    key: K,
    value: SettingsDraft[K]
  ) => setDraft((current) => ({ ...current, [key]: value }));
  const error = (field: ClientField) => {
    const problem = problems[field];
    return problem === undefined ? undefined : problemText(problem);
  };
  const realmAccess =
    limits === null ? null : realmAccessLifetime(limits, draft.environment);
  return (
    <ClientFormFrame
      heading={t('admin.clients.settings.heading')}
      locked={locked}
      onSubmit={() => {
        const found = settingsProblemsOf(draft, limits);
        setProblems(found);
        setUnchanged(false);
        if (Object.keys(found).length > 0) return;
        if (!onReview(settingsPatchOf(client, draft))) setUnchanged(true);
      }}
    >
      {Object.keys(problems).length > 0 ? (
        <Alert variant="error">{t('admin.clients.problem.summary')}</Alert>
      ) : null}
      {unchanged ? (
        <Alert variant="info">{t('admin.clients.unchanged')}</Alert>
      ) : null}
      <ClientSettingRow
        field="name"
        value={client.name}
        {...(error('name') === undefined
          ? {}
          : { error: error('name') as string })}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.name}
            onChange={(value) => set('name', value)}
            disabled={locked}
          />
        )}
      />
      <ClientSettingRow
        field="description"
        value={client.description}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.description}
            onChange={(value) => set('description', value)}
            disabled={locked}
          />
        )}
      />
      <ClientSettingRow
        field="verifiedDomain"
        value={client.verifiedDomain}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.verifiedDomain}
            onChange={(value) => set('verifiedDomain', value)}
            // Only a client an operator provisioned takes a verified domain (ADR-019 Decision 6).
            disabled={locked || !client.provisionedByOperator}
          />
        )}
      />
      <ClientSettingRow
        field="backchannelLogoutUri"
        value={client.backchannelLogoutUri}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.backchannelLogoutUri}
            onChange={(value) => set('backchannelLogoutUri', value)}
            disabled={locked}
            inputMode="url"
          />
        )}
      />
      <ClientSettingRow
        field="backchannelLogoutSessionRequired"
        value={client.backchannelLogoutSessionRequired}
        control={(field) => (
          <CheckControl
            field={field}
            checked={draft.backchannelLogoutSessionRequired}
            onChange={(value) => set('backchannelLogoutSessionRequired', value)}
            disabled={locked}
          >
            {t('admin.clients.logout-session.check')}
          </CheckControl>
        )}
      />
      <ClientSettingRow
        field="environment"
        value={client.environment}
        control={(field) => (
          <div className="flex flex-col gap-2">
            <SelectControl
              field={field}
              value={draft.environment}
              onChange={(value) =>
                set('environment', value as ClientEnvironment)
              }
              disabled={locked}
              options={ENVIRONMENTS.map((environment) => ({
                value: environment,
                label: environmentName(environment),
              }))}
            />
            <Text className="text-sm">
              <EffectiveEnvironment
                environment={draft.environment}
                limits={limits}
              />
            </Text>
          </div>
        )}
      />
      <ClientSettingRow
        field="accessTokenLifespanSeconds"
        value={client.accessTokenLifespanSeconds}
        {...(error('accessTokenLifespanSeconds') === undefined
          ? {}
          : { error: error('accessTokenLifespanSeconds') as string })}
        control={(field) => (
          <div className="flex flex-col gap-1">
            <TextControl
              field={field}
              value={draft.accessTokenLifespanSeconds}
              onChange={(value) => set('accessTokenLifespanSeconds', value)}
              disabled={locked}
              inputMode="numeric"
            />
            <Text className="text-muted-foreground text-sm">
              {realmAccess === null
                ? t('admin.clients.lifetime.unknown')
                : t('admin.clients.lifetime.realm', {
                    seconds: formatNumber(realmAccess),
                  })}
            </Text>
          </div>
        )}
      />
      <ClientSettingRow
        field="refreshTokenLifespanSeconds"
        value={client.refreshTokenLifespanSeconds}
        {...(error('refreshTokenLifespanSeconds') === undefined
          ? {}
          : { error: error('refreshTokenLifespanSeconds') as string })}
        control={(field) => (
          <div className="flex flex-col gap-1">
            <TextControl
              field={field}
              value={draft.refreshTokenLifespanSeconds}
              onChange={(value) => set('refreshTokenLifespanSeconds', value)}
              disabled={locked}
              inputMode="numeric"
            />
            <Text className="text-muted-foreground text-sm">
              {limits === null
                ? t('admin.clients.lifetime.unknown')
                : t('admin.clients.lifetime.realm', {
                    seconds: formatNumber(limits.refreshTokenLifespanSeconds),
                  })}
            </Text>
          </div>
        )}
      />
      <ClientSettingRow
        field="idTokenSignedResponseAlg"
        value={client.idTokenSignedResponseAlg}
        control={(field) => (
          <SelectControl
            field={field}
            value={draft.idTokenSignedResponseAlg}
            onChange={(value) => set('idTokenSignedResponseAlg', value)}
            disabled={locked}
            options={[
              { value: '', label: t('admin.clients.id-token-alg.realm') },
              ...ID_TOKEN_ALGORITHMS.map((algorithm) => ({
                value: algorithm,
                label: algorithm,
              })),
            ]}
          />
        )}
      />
      <ClientSettingRow
        field="introspectionRateLimit"
        value={client.introspectionRateLimit}
        {...(error('introspectionRateLimit') === undefined
          ? {}
          : { error: error('introspectionRateLimit') as string })}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.introspectionRateLimit}
            onChange={(value) => set('introspectionRateLimit', value)}
            disabled={locked}
            inputMode="numeric"
          />
        )}
      />
    </ClientFormFrame>
  );
}

/** What the Access tab edits. */
export interface AccessDraft {
  readonly redirectUris: string;
  readonly postLogoutRedirectUris: string;
  readonly grantTypes: readonly string[];
  readonly scopes: string;
  readonly clientCredentialsScopes: string;
  readonly requirePkce: boolean;
  readonly dpopBoundAccessTokens: boolean;
  readonly firstPartyProfile: string;
  readonly firstPartyReason: string;
  readonly flows: readonly string[];
  readonly emailCodeAfterPassword: boolean;
  readonly pkceRequired: boolean;
  readonly eventAudiences: string;
}

export function accessDraftOf(client: AdminSchemas.AdminClient): AccessDraft {
  return {
    redirectUris: client.redirectUris.join('\n'),
    postLogoutRedirectUris: client.postLogoutRedirectUris.join('\n'),
    grantTypes: [...client.grantTypes],
    scopes: client.scopes.join(' '),
    clientCredentialsScopes: client.clientCredentialsScopes?.join(' ') ?? '',
    requirePkce: client.requirePkce,
    dpopBoundAccessTokens: client.dpopBoundAccessTokens,
    firstPartyProfile: client.firstPartyProfile ?? '',
    firstPartyReason: client.firstPartyReason ?? '',
    flows: [...(client.firstPartyPolicy?.flows ?? ['login'])],
    emailCodeAfterPassword:
      client.firstPartyPolicy?.emailCodeAfterPassword ?? false,
    pkceRequired: client.firstPartyPolicy?.pkceRequired ?? true,
    eventAudiences: client.eventAudiences.join('\n'),
  };
}

/** The grants, in the order the Access tab lists them. */
const GRANT_ORDER: readonly string[] = [
  'authorization_code',
  'refresh_token',
  'client_credentials',
  TOKEN_EXCHANGE_GRANT,
  JWT_BEARER_GRANT,
  DEVICE_CODE_GRANT,
];

/**
 * The grants the Access tab offers: the device grant and ID-JAG only when the deployment
 * advertises them (#701: the device grant's switch shows only where the server has it), or when
 * the client holds one already, so it can be taken away.
 */
export function offeredGrants(
  held: readonly string[],
  grants: AdvertisedGrants
): readonly string[] {
  return GRANT_ORDER.filter((grant) => {
    if (held.includes(grant)) return true;
    if (grant === DEVICE_CODE_GRANT) return grants.deviceCode;
    if (grant === JWT_BEARER_GRANT) return grants.idJag;
    return true;
  });
}

/**
 * The draft once `profile` is chosen. DPoP is on by default for a native app's backend (ADR-017
 * question 24, #716): choosing that profile ticks it, and the admin may untick it, a security
 * change the approval shows.
 */
export function withFirstPartyProfile(
  draft: AccessDraft,
  profile: string
): AccessDraft {
  const becomesNative =
    profile === 'native_backend' && draft.firstPartyProfile !== profile;
  return {
    ...draft,
    firstPartyProfile: profile,
    ...(becomesNative ? { dpopBoundAccessTokens: true } : {}),
  };
}

/** The patch the Access tab's draft makes: only what it changes. */
export function accessPatchOf(
  client: AdminSchemas.AdminClient,
  draft: AccessDraft
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  const redirectUris = linesIn(draft.redirectUris);
  if (!sameValue(redirectUris, client.redirectUris))
    patch['redirectUris'] = redirectUris;
  const postLogout = linesIn(draft.postLogoutRedirectUris);
  if (!sameValue(postLogout, client.postLogoutRedirectUris)) {
    patch['postLogoutRedirectUris'] = postLogout;
  }
  const grantTypes = GRANT_ORDER.filter((grant) =>
    draft.grantTypes.includes(grant)
  );
  const heldGrants = GRANT_ORDER.filter((grant) =>
    (client.grantTypes as readonly string[]).includes(grant)
  );
  if (!sameValue(grantTypes, heldGrants)) patch['grantTypes'] = grantTypes;
  // The code response type goes with the authorization_code grant, and only with it: the admin
  // API refuses one without the other, and derives neither on an update.
  const responseTypes = grantTypes.includes('authorization_code')
    ? ['code']
    : [];
  if (!sameValue(responseTypes, [...client.responseTypes])) {
    patch['responseTypes'] = responseTypes;
  }
  const scopes = scopesIn(draft.scopes);
  if (!sameValue(scopes, client.scopes)) patch['scopes'] = scopes;
  const machineScopes =
    draft.clientCredentialsScopes.trim() === ''
      ? null
      : scopesIn(draft.clientCredentialsScopes);
  if (!sameValue(machineScopes, client.clientCredentialsScopes)) {
    patch['clientCredentialsScopes'] = machineScopes;
  }
  if (draft.requirePkce !== client.requirePkce)
    patch['requirePkce'] = draft.requirePkce;
  const profile =
    draft.firstPartyProfile === '' ? null : draft.firstPartyProfile;
  // A client that becomes `native_backend` gets DPoP unless the patch names it (#716), so the
  // patch always names what the form shows.
  const becomesNative =
    profile === 'native_backend' &&
    client.firstPartyProfile !== 'native_backend';
  if (
    becomesNative ||
    draft.dpopBoundAccessTokens !== client.dpopBoundAccessTokens
  ) {
    patch['dpopBoundAccessTokens'] = draft.dpopBoundAccessTokens;
  }
  if (profile !== client.firstPartyProfile)
    patch['firstPartyProfile'] = profile;
  const reason =
    profile === null || draft.firstPartyReason.trim() === ''
      ? null
      : draft.firstPartyReason.trim();
  if (reason !== client.firstPartyReason) patch['firstPartyReason'] = reason;
  if (profile === 'native_backend') {
    const policy = {
      flows: ['login', 'register', 'reset'].filter((flow) =>
        draft.flows.includes(flow)
      ),
      emailCodeAfterPassword: draft.emailCodeAfterPassword,
      pkceRequired: draft.pkceRequired,
    };
    if (!sameValue(policy, client.firstPartyPolicy))
      patch['firstPartyPolicy'] = policy;
  }
  const eventAudiences = linesIn(draft.eventAudiences);
  if (!sameValue(eventAudiences, client.eventAudiences))
    patch['eventAudiences'] = eventAudiences;
  return patch;
}

/**
 * The Access tab's form: the redirect and post-logout URIs, the flows (the device grant and
 * ID-JAG only where the deployment has them), the scopes, PKCE and DPoP, first-party trust and the
 * resources the client may report on (#1741), which no public client has. PAR and JAR come with
 * federation (#726), and the form says so.
 */
export function ClientAccessForm({
  client,
  grants,
  locked,
  onReview,
}: {
  readonly client: AdminSchemas.AdminClient;
  readonly grants: AdvertisedGrants;
  readonly locked: boolean;
  readonly onReview: (patch: Record<string, unknown>) => boolean;
}) {
  const { t } = useTranslator();
  const label = useClientFieldLabel();
  const grantName = useGrantName();
  const [draft, setDraft] = useState<AccessDraft>(() => accessDraftOf(client));
  const [unchanged, setUnchanged] = useState(false);
  const set = <K extends keyof AccessDraft>(key: K, value: AccessDraft[K]) =>
    setDraft((current) => ({ ...current, [key]: value }));
  return (
    <ClientFormFrame
      heading={t('admin.clients.access.heading')}
      locked={locked}
      onSubmit={() => {
        setUnchanged(false);
        if (!onReview(accessPatchOf(client, draft))) setUnchanged(true);
      }}
    >
      {unchanged ? (
        <Alert variant="info">{t('admin.clients.unchanged')}</Alert>
      ) : null}
      <ClientSettingRow
        field="redirectUris"
        value={client.redirectUris}
        control={(field) => (
          <LinesControl
            field={field}
            value={draft.redirectUris}
            onChange={(value) => set('redirectUris', value)}
            disabled={locked}
          />
        )}
      />
      <ClientSettingRow
        field="postLogoutRedirectUris"
        value={client.postLogoutRedirectUris}
        control={(field) => (
          <LinesControl
            field={field}
            value={draft.postLogoutRedirectUris}
            onChange={(value) => set('postLogoutRedirectUris', value)}
            disabled={locked}
          />
        )}
      />
      <ClientSettingRow
        field="grantTypes"
        value={client.grantTypes}
        control={(field) => (
          <ChoicesControl
            field={field}
            legend={label('grantTypes') ?? 'grantTypes'}
            chosen={draft.grantTypes}
            onChange={(value) => set('grantTypes', value)}
            disabled={locked}
            options={offeredGrants(client.grantTypes, grants).map((grant) => ({
              value: grant,
              label: grantName(grant),
            }))}
          />
        )}
      />
      <ClientSettingRow
        field="scopes"
        value={client.scopes}
        control={(field) => (
          <LinesControl
            field={field}
            value={draft.scopes}
            onChange={(value) => set('scopes', value)}
            disabled={locked}
          />
        )}
      />
      <ClientSettingRow
        field="clientCredentialsScopes"
        value={client.clientCredentialsScopes}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.clientCredentialsScopes}
            onChange={(value) => set('clientCredentialsScopes', value)}
            disabled={locked}
          />
        )}
      />
      <ClientSettingRow
        field="requirePkce"
        value={client.requirePkce}
        control={(field) => (
          <CheckControl
            field={field}
            checked={draft.requirePkce}
            onChange={(value) => set('requirePkce', value)}
            disabled={locked}
          >
            {t('admin.clients.pkce.check')}
          </CheckControl>
        )}
      />
      <ClientSettingRow
        field="dpopBoundAccessTokens"
        value={client.dpopBoundAccessTokens}
        control={(field) => (
          <CheckControl
            field={field}
            checked={draft.dpopBoundAccessTokens}
            onChange={(value) => set('dpopBoundAccessTokens', value)}
            disabled={locked}
          >
            {t('admin.clients.dpop.check')}
          </CheckControl>
        )}
      />
      <ClientSettingRow
        field="firstPartyProfile"
        value={client.firstPartyProfile}
        control={(field) => (
          <SelectControl
            field={field}
            value={draft.firstPartyProfile}
            onChange={(value) =>
              setDraft((current) => withFirstPartyProfile(current, value))
            }
            disabled={locked}
            options={[
              { value: '', label: t('admin.clients.first-party.none') },
              {
                value: 'web_redirect',
                label: t('admin.clients.first-party.web'),
              },
              {
                value: 'native_backend',
                label: t('admin.clients.first-party.native'),
              },
            ]}
          />
        )}
      />
      {draft.firstPartyProfile === '' ? null : (
        <ClientSettingRow
          field="firstPartyReason"
          value={client.firstPartyReason}
          control={(field) => (
            <TextControl
              field={field}
              value={draft.firstPartyReason}
              onChange={(value) => set('firstPartyReason', value)}
              disabled={locked}
            />
          )}
        />
      )}
      {draft.firstPartyProfile === 'native_backend' ? (
        <ClientSettingRow
          field="firstPartyPolicy"
          value={client.firstPartyPolicy}
          control={(field) => (
            <div className="flex flex-col gap-3">
              <ChoicesControl
                field={field}
                legend={label('firstPartyPolicy') ?? 'firstPartyPolicy'}
                chosen={draft.flows}
                onChange={(value) => set('flows', value)}
                disabled={locked}
                options={[
                  {
                    value: 'login',
                    label: t('admin.clients.first-party.flow-login'),
                  },
                  {
                    value: 'register',
                    label: t('admin.clients.first-party.flow-register'),
                  },
                  {
                    value: 'reset',
                    label: t('admin.clients.first-party.flow-reset'),
                  },
                ]}
              />
              {/* The server refuses it switched on: shown only to switch it off. */}
              {client.firstPartyPolicy?.emailCodeAfterPassword === true ? (
                <NativeCheck
                  checked={draft.emailCodeAfterPassword}
                  onChange={(value) => set('emailCodeAfterPassword', value)}
                  disabled={locked}
                >
                  {t('admin.clients.first-party.email-code')}
                </NativeCheck>
              ) : null}
              <NativeCheck
                checked={draft.pkceRequired}
                onChange={(value) => set('pkceRequired', value)}
                disabled={locked}
              >
                {t('admin.clients.first-party.pkce')}
              </NativeCheck>
            </div>
          )}
        />
      ) : null}
      {client.tokenEndpointAuthMethod === 'none' &&
      client.eventAudiences.length === 0 ? null : (
        <ClientSettingRow
          field="eventAudiences"
          value={client.eventAudiences}
          control={(field) => (
            <LinesControl
              field={field}
              value={draft.eventAudiences}
              onChange={(value) => set('eventAudiences', value)}
              disabled={locked}
            />
          )}
        />
      )}
      <NotYet heading={t('admin.clients.access.not-yet')}>
        {t('admin.clients.access.par-jar')}
      </NotYet>
    </ClientFormFrame>
  );
}

/** A checkbox of its own label, inside a field that groups several. */
function NativeCheck({
  checked,
  onChange,
  disabled,
  children,
}: {
  readonly checked: boolean;
  readonly onChange: (checked: boolean) => void;
  readonly disabled: boolean;
  readonly children: ReactNode;
}) {
  const id = useId();
  return (
    <div className="flex items-start gap-2">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
        className={CHECKBOX_CLASS}
      />
      <label htmlFor={id} className="text-foreground text-sm">
        {children}
      </label>
    </div>
  );
}

/** What a tab does not set yet, and where it is tracked. */
export function NotYet({
  heading,
  children,
}: {
  readonly heading: string;
  readonly children: ReactNode;
}) {
  return (
    <div
      data-not-yet=""
      className="rounded-control border-border mt-2 border border-dashed p-3"
    >
      <p className="text-foreground text-sm font-medium">{heading}</p>
      <p className="text-muted-foreground mt-1 text-sm">{children}</p>
    </div>
  );
}

/** What the Credentials tab's key form edits. */
export interface KeysDraft {
  readonly tokenEndpointAuthMethod: AdminSchemas.AdminClient['tokenEndpointAuthMethod'];
  readonly jwksUri: string;
  readonly jwks: string;
}

export function keysDraftOf(client: AdminSchemas.AdminClient): KeysDraft {
  return {
    tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
    jwksUri: client.jwksUri ?? '',
    jwks: client.jwks === null ? '' : JSON.stringify(client.jwks, null, 2),
  };
}

/**
 * The patch the Credentials tab's key form makes, or why not: a key set must hold public keys
 * alone, and is never sent with a private member (`publicKeysOf`).
 */
export function keysPatchOf(
  client: AdminSchemas.AdminClient,
  draft: KeysDraft
): { readonly patch: Record<string, unknown> } | { readonly problem: 'keys' } {
  const patch: Record<string, unknown> = {};
  if (draft.tokenEndpointAuthMethod !== client.tokenEndpointAuthMethod) {
    patch['tokenEndpointAuthMethod'] = draft.tokenEndpointAuthMethod;
  }
  const uri = draft.jwksUri.trim() === '' ? null : draft.jwksUri.trim();
  if (uri !== client.jwksUri) patch['jwksUri'] = uri;
  if (draft.jwks.trim() === '') {
    if (client.jwks !== null) patch['jwks'] = null;
  } else {
    const keys = publicKeysOf(draft.jwks);
    if ('problem' in keys) return { problem: 'keys' };
    if (!sameValue(keys, client.jwks)) patch['jwks'] = keys;
  }
  return { patch };
}

/** The full new-client form's draft: the members a new client needs, which its page then changes. */
export interface NewClientDraft {
  readonly name: string;
  readonly description: string;
  readonly tokenEndpointAuthMethod: AdminSchemas.AdminClient['tokenEndpointAuthMethod'];
  readonly grantTypes: readonly string[];
  readonly redirectUris: string;
  readonly scopes: string;
  readonly environment: ClientEnvironment;
  readonly jwksUri: string;
}

/** What the full form gets wrong before anything is asked, by field. */
export type NewClientProblems = Partial<
  Record<'name' | 'grantTypes' | 'jwksUri', ClientFormProblem>
>;

/**
 * What the full form refuses before it asks anything: a client with no name or no flow, and a
 * `private_key_jwt` client with no key set, which the admin API registers only with one
 * (RFC 7591 §2).
 */
export function newClientProblemsOf(draft: NewClientDraft): NewClientProblems {
  return {
    ...(draft.name.trim() === '' ? { name: { kind: 'required' } } : {}),
    ...(draft.grantTypes.length === 0
      ? { grantTypes: { kind: 'required' } }
      : {}),
    ...(draft.tokenEndpointAuthMethod === 'private_key_jwt' &&
    draft.jwksUri.trim() === ''
      ? { jwksUri: { kind: 'required' } }
      : {}),
  };
}

/** The body the full form's draft creates a client with: the code response type with its grant. */
export function newClientBodyOf(
  draft: NewClientDraft
): Record<string, unknown> {
  const description = draft.description.trim();
  return {
    name: draft.name.trim(),
    ...(description === '' ? {} : { description }),
    tokenEndpointAuthMethod: draft.tokenEndpointAuthMethod,
    ...(draft.tokenEndpointAuthMethod === 'private_key_jwt'
      ? { jwksUri: draft.jwksUri.trim() }
      : {}),
    grantTypes: [...draft.grantTypes],
    responseTypes: draft.grantTypes.includes('authorization_code')
      ? ['code']
      : [],
    redirectUris: linesIn(draft.redirectUris),
    scopes: scopesIn(draft.scopes),
    environment: draft.environment,
  };
}

/**
 * The full new-client form's fields, each with its explanation and docs link as on a client's
 * page: the name, the authentication method and, for `private_key_jwt`, its key set URL, the
 * flows the deployment offers, the redirect URIs, the scopes and the environment, within the
 * realm's ceiling.
 */
export function NewClientFields({
  draft,
  set,
  problems,
  disabled,
  environments,
  grants,
}: {
  readonly draft: NewClientDraft;
  readonly set: <K extends keyof NewClientDraft>(
    key: K,
    value: NewClientDraft[K]
  ) => void;
  readonly problems: NewClientProblems;
  readonly disabled: boolean;
  readonly environments: readonly ClientEnvironment[];
  readonly grants: AdvertisedGrants;
}) {
  const { t } = useTranslator();
  const label = useClientFieldLabel();
  const problemText = useProblemText();
  const environmentName = useEnvironmentName();
  const grantName = useGrantName();
  const error = (field: keyof NewClientProblems) => {
    const problem = problems[field];
    return problem === undefined ? {} : { error: problemText(problem) };
  };
  return (
    <>
      <ClientSettingRow
        field="name"
        value={draft.name}
        {...error('name')}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.name}
            onChange={(value) => set('name', value)}
            disabled={disabled}
          />
        )}
      />
      <ClientSettingRow
        field="description"
        value={draft.description.trim() === '' ? null : draft.description}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.description}
            onChange={(value) => set('description', value)}
            disabled={disabled}
          />
        )}
      />
      <ClientSettingRow
        field="tokenEndpointAuthMethod"
        value={draft.tokenEndpointAuthMethod}
        control={(field) => (
          <SelectControl
            field={field}
            value={draft.tokenEndpointAuthMethod}
            onChange={(value) =>
              set(
                'tokenEndpointAuthMethod',
                value as NewClientDraft['tokenEndpointAuthMethod']
              )
            }
            disabled={disabled}
            options={[
              {
                value: 'client_secret_basic',
                label: t('admin.clients.auth.basic'),
              },
              {
                value: 'client_secret_post',
                label: t('admin.clients.auth.post'),
              },
              {
                value: 'private_key_jwt',
                label: t('admin.clients.auth.private-key-jwt'),
              },
              { value: 'none', label: t('admin.clients.auth.none') },
            ]}
          />
        )}
      />
      {draft.tokenEndpointAuthMethod === 'private_key_jwt' ? (
        <ClientSettingRow
          field="jwksUri"
          value={draft.jwksUri.trim() === '' ? null : draft.jwksUri}
          {...error('jwksUri')}
          control={(field) => (
            <TextControl
              field={field}
              value={draft.jwksUri}
              onChange={(value) => set('jwksUri', value)}
              disabled={disabled}
              inputMode="url"
            />
          )}
        />
      ) : null}
      <ClientSettingRow
        field="grantTypes"
        value={draft.grantTypes}
        {...error('grantTypes')}
        control={(field) => (
          <ChoicesControl
            field={field}
            legend={label('grantTypes') ?? 'grantTypes'}
            chosen={draft.grantTypes}
            onChange={(value) => set('grantTypes', value)}
            disabled={disabled}
            options={offeredGrants([], grants).map((grant) => ({
              value: grant,
              label: grantName(grant),
            }))}
          />
        )}
      />
      <ClientSettingRow
        field="redirectUris"
        value={linesIn(draft.redirectUris)}
        control={(field) => (
          <LinesControl
            field={field}
            value={draft.redirectUris}
            onChange={(value) => set('redirectUris', value)}
            disabled={disabled}
          />
        )}
      />
      <ClientSettingRow
        field="scopes"
        value={scopesIn(draft.scopes)}
        control={(field) => (
          <TextControl
            field={field}
            value={draft.scopes}
            onChange={(value) => set('scopes', value)}
            disabled={disabled}
          />
        )}
      />
      <ClientSettingRow
        field="environment"
        value={draft.environment}
        control={(field) => (
          <SelectControl
            field={field}
            value={draft.environment}
            onChange={(value) => set('environment', value as ClientEnvironment)}
            disabled={disabled}
            options={environments.map((environment) => ({
              value: environment,
              label: environmentName(environment),
            }))}
          />
        )}
      />
    </>
  );
}

/**
 * The Credentials tab's form of how the client authenticates: its method, and for
 * `private_key_jwt` the URL of its key set or the keys themselves, public members only.
 */
export function ClientKeysForm({
  client,
  locked,
  onReview,
}: {
  readonly client: AdminSchemas.AdminClient;
  readonly locked: boolean;
  readonly onReview: (patch: Record<string, unknown>) => boolean;
}) {
  const { t } = useTranslator();
  const problemText = useProblemText();
  const [draft, setDraft] = useState<KeysDraft>(() => keysDraftOf(client));
  const [problem, setProblem] = useState<'keys' | null>(null);
  const [unchanged, setUnchanged] = useState(false);
  const set = <K extends keyof KeysDraft>(key: K, value: KeysDraft[K]) =>
    setDraft((current) => ({ ...current, [key]: value }));
  return (
    <ClientFormFrame
      heading={t('admin.clients.keys.heading')}
      locked={locked}
      onSubmit={() => {
        setUnchanged(false);
        const result = keysPatchOf(client, draft);
        if ('problem' in result) {
          setProblem(result.problem);
          return;
        }
        setProblem(null);
        if (!onReview(result.patch)) setUnchanged(true);
      }}
    >
      {unchanged ? (
        <Alert variant="info">{t('admin.clients.unchanged')}</Alert>
      ) : null}
      <ClientSettingRow
        field="tokenEndpointAuthMethod"
        value={client.tokenEndpointAuthMethod}
        control={(field) => (
          <SelectControl
            field={field}
            value={draft.tokenEndpointAuthMethod}
            onChange={(value) =>
              set(
                'tokenEndpointAuthMethod',
                value as KeysDraft['tokenEndpointAuthMethod']
              )
            }
            disabled={locked}
            options={[
              {
                value: 'client_secret_basic',
                label: t('admin.clients.auth.basic'),
              },
              {
                value: 'client_secret_post',
                label: t('admin.clients.auth.post'),
              },
              {
                value: 'private_key_jwt',
                label: t('admin.clients.auth.private-key-jwt'),
              },
              { value: 'none', label: t('admin.clients.auth.none') },
            ]}
          />
        )}
      />
      {draft.tokenEndpointAuthMethod === 'private_key_jwt' ? (
        <>
          <ClientSettingRow
            field="jwksUri"
            value={client.jwksUri}
            control={(field) => (
              <TextControl
                field={field}
                value={draft.jwksUri}
                onChange={(value) => set('jwksUri', value)}
                disabled={locked}
                inputMode="url"
              />
            )}
          />
          <ClientSettingRow
            field="jwks"
            value={client.jwks}
            {...(problem === null
              ? {}
              : { error: problemText({ kind: problem }) })}
            control={(field) => (
              <LinesControl
                field={field}
                value={draft.jwks}
                onChange={(value) => set('jwks', value)}
                disabled={locked}
              />
            )}
          />
        </>
      ) : null}
    </ClientFormFrame>
  );
}

/**
 * A change's preview as the review shows it: the admin API's, with the sign-in policy, which is
 * several settings in one field, in the words of `signInText`, and the agent fields in those of
 * `agentText`: an empty mode by the form's own word for it, the agent types by their names.
 */
export function clientPreviewOf(
  preview: AdminSchemas.AdminChangePreview,
  signInText: (policy: unknown) => string,
  agentText: (path: string, value: unknown) => unknown
): ChangePreviewData {
  return {
    class: preview.class,
    approvalRequired: preview.approvalRequired,
    twoAdmin: preview.twoAdmin,
    eligibleApprovers: preview.eligibleApprovers,
    endingAgentNodes: preview.endingAgentNodes,
    changes: preview.changes.map((change) => {
      const shown =
        change.path === 'signInPolicy'
          ? signInText
          : (value: unknown) => agentText(change.path, value);
      return {
        ...change,
        before: shown(change.before),
        after: shown(change.after),
      };
    }),
  };
}

/** A link to an `https` document the page may draw, or `undefined`. */
export function httpsHref(value: string | null): string | undefined {
  if (value === null) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

/** The note a client registered from a Client ID Metadata Document shows: read-only, and where its document is. */
export function CimdNotice({ document }: { readonly document: string }) {
  const { t } = useTranslator();
  const href = httpsHref(document);
  return (
    <Alert variant="info" data-cimd="">
      {t('admin.clients.cimd.body')}{' '}
      {href === undefined ? (
        <code className="font-mono wrap-anywhere">{document}</code>
      ) : (
        <Link href={href} target="_blank" className="wrap-anywhere">
          {t('admin.clients.cimd.link')}
        </Link>
      )}
    </Alert>
  );
}

/** A grant's name list, as the facts show it. */
export function GrantNames({ grants }: { readonly grants: readonly string[] }) {
  const grantName = useGrantName();
  return <>{grants.map((grant) => grantName(grant)).join(', ')}</>;
}

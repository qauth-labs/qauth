import type { AdminSchemas } from '@qauth-labs/admin';
import { Button, Heading, Input, Label, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ChangePreviewData } from '@qauth-labs/ui/interactive';
import { type KeyboardEvent, useId, useState } from 'react';

import type { ClientChoices, ClientOrigin } from '../server/scopes';
import type { DescribedField } from './administration';
import { NativeCheckbox } from './administration';

/**
 * WHAT THE SCOPE CATALOG SCREENS SHARE (#702, ADR-020 §3): the address of a
 * scope's page, the form of a scope (its value, its consent text by locale,
 * its sensitive flag and the clients it is open to), the client picker, and
 * how a scope's change is shown in its diff.
 *
 * The form checks what it can say plainly, as the admin API takes it, so a
 * value it would refuse rarely reaches a review; the admin API checks the
 * rest, and the review shows its refusal.
 *
 * The catalog narrows a client's own scopes, never widens them: a client gets
 * a scope of the catalog only when its own scopes hold it and the scope is
 * open to it. A system scope keeps its meaning: only its consent text changes.
 */

/** The locale every scope's consent text is given in, and the one shown when no other matches. */
export const FALLBACK_LOCALE = 'en';

/** What `clients` holds for a scope open to every client of the realm. */
export const ANY_CLIENT = 'any_client';

/** The longest scope value. */
const SCOPE_MAX_LENGTH = 128;
/** The most locales one scope's text is given in. */
export const LOCALES_MAX = 16;
/** The longest consent text. */
const TEXT_MAX_LENGTH = 280;
/** The most clients one scope is open to by name. */
const CLIENTS_MAX = 100;
/** The longest client_id. */
const CLIENT_ID_MAX_LENGTH = 255;
/** The longest locale tag. */
const LOCALE_MAX_LENGTH = 35;
/** The clients the picker shows for one search. */
const PICKER_LIMIT = 10;

/**
 * A scope value an operator adds: RFC 6749 §3.3's characters, without `"`, `\`, `<` and `>`, and
 * without `*`, `{` and `}`, so no scope reads as a pattern: there are no parameterized scopes.
 */
const SCOPE_PATTERN = /^[!#$%&'()+,\-./0-9:;=?@A-Z[\]^_`a-z|~]+$/;
/** A BCP 47 language tag, as the catalog keys a text by: `en`, `pt-BR`. */
const LOCALE_PATTERN = /^[a-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;
/**
 * A consent text, as the consent step shows one: no `<` or `>`, no control or invisible
 * character, and no space at either end.
 */
const CONSENT_TEXT =
  /^[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0](?:[^<>\p{C}\p{Zl}\p{Zp}\u115F\u1160\u3164\uFFA0]*[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0])?$/u;
/** A character no client_id the console sends holds. */
// oxlint-disable-next-line no-control-regex -- the control characters are what it refuses
const UNSHOWABLE = /[\u0000-\u001f\u007f-\u009f]/;
/** QAuth's own scopes, which every catalog holds already: no operator adds one. */
const OWN_SCOPES: ReadonlySet<string> = new Set([
  'openid',
  'profile',
  'email',
  'offline_access',
]);

/** The page of one scope. */
export const scopePath = (scopeId: string) =>
  `/scopes/${encodeURIComponent(scopeId)}`;

/** Whether `scope` is one of QAuth's own, in any case: the system scopes, `agent:*` and `qauth:*`. */
function isOwnScope(scope: string): boolean {
  const folded = scope.toLowerCase();
  return (
    OWN_SCOPES.has(folded) ||
    folded.startsWith('agent:') ||
    folded.startsWith('qauth:')
  );
}

/** One consent text of a scope's form: its locale and its text. */
export interface TextRow {
  readonly locale: string;
  readonly text: string;
}

/** A scope as its form holds it. */
export interface ScopeDraft {
  /** The scope value; it never changes once the scope exists. */
  readonly scope: string;
  /** The consent texts, English first. */
  readonly texts: readonly TextRow[];
  readonly sensitive: boolean;
  /** Whether it is open to every client of the realm, or only to {@link clients}. */
  readonly anyClient: boolean;
  readonly clients: readonly string[];
}

/** The locales of `text`, English first, then by tag. */
export function localesOf(text: Readonly<Record<string, string>>): string[] {
  return Object.keys(text).sort((a, b) =>
    a === FALLBACK_LOCALE
      ? -1
      : b === FALLBACK_LOCALE
        ? 1
        : a < b
          ? -1
          : a > b
            ? 1
            : 0
  );
}

/** A scope as its form starts from it; a new scope's form from nothing. */
export function scopeDraftOf(
  scope: AdminSchemas.AdminScope | null
): ScopeDraft {
  if (scope === null) {
    return {
      scope: '',
      texts: [{ locale: FALLBACK_LOCALE, text: '' }],
      sensitive: false,
      anyClient: true,
      clients: [],
    };
  }
  const locales = localesOf(scope.text);
  return {
    scope: scope.scope,
    texts: (locales.includes(FALLBACK_LOCALE)
      ? locales
      : [FALLBACK_LOCALE, ...locales]
    ).map((locale) => ({ locale, text: scope.text[locale] ?? '' })),
    sensitive: scope.sensitive,
    anyClient: scope.clients === ANY_CLIENT,
    clients: scope.clients === ANY_CLIENT ? [] : [...scope.clients],
  };
}

/** A draft's consent texts as the admin API takes them: one object, by locale. */
export function textOf(draft: ScopeDraft): Record<string, string> {
  return Object.fromEntries(draft.texts.map((row) => [row.locale, row.text]));
}

/** A draft's clients as the admin API takes them: `any_client`, or the client_ids. */
export function clientsOf(draft: ScopeDraft): typeof ANY_CLIENT | string[] {
  return draft.anyClient ? ANY_CLIENT : [...draft.clients];
}

/** Whether two values of `text` or `clients` hold the same, as the admin API compares them. */
function sameValue(a: unknown, b: unknown): boolean {
  if (typeof a === 'string' || typeof b === 'string') return a === b;
  if (Array.isArray(a) && Array.isArray(b)) {
    return (
      a.length === b.length && a.every((entry, index) => entry === b[index])
    );
  }
  const left = a as Readonly<Record<string, string>>;
  const right = b as Readonly<Record<string, string>>;
  const keys = Object.keys(left);
  return (
    keys.length === Object.keys(right).length &&
    keys.every((key) => Object.hasOwn(right, key) && left[key] === right[key])
  );
}

/**
 * The merge patch that takes `scope` to `draft` (RFC 7396): `text` and `clients` whole, when they
 * change, as the admin API replaces them; `sensitive` when it changes. Empty when nothing does.
 */
export function scopePatchOf(
  scope: AdminSchemas.AdminScope,
  draft: ScopeDraft
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  const text = textOf(draft);
  if (!sameValue(scope.text, text)) patch['text'] = text;
  if (scope.system) return patch;
  if (draft.sensitive !== scope.sensitive) patch['sensitive'] = draft.sensitive;
  const clients = clientsOf(draft);
  if (!sameValue(scope.clients, clients)) patch['clients'] = clients;
  return patch;
}

/** The labels of a scope's diff, by path: the scope, each locale's text, the flag and the clients. */
export function useScopeLabel(): (path: string) => string | undefined {
  const { t } = useTranslator();
  return (path) => {
    if (path.startsWith('text.')) {
      return t('admin.scopes.field.text-in', {
        locale: path.slice('text.'.length),
      });
    }
    switch (path) {
      case 'scope':
        return t('admin.scopes.field.scope');
      case 'sensitive':
        return t('admin.scopes.field.sensitive');
      case 'clients':
        return t('admin.scopes.field.clients');
      default:
        return undefined;
    }
  };
}

/**
 * A client_id as a review shows it: with who registered the client, when it was not an operator,
 * for such a client may carry any name.
 */
export function useClientText(
  choices: ClientChoices | null
): (clientId: string) => string {
  const { t } = useTranslator();
  const origins = new Map(
    choices?.clients.map((client) => [client.clientId, client.origin])
  );
  return (clientId) => {
    const origin = origins.get(clientId);
    return origin === undefined || origin === 'operator'
      ? clientId
      : t('admin.scopes.client-unverified', { client: clientId, origin });
  };
}

/** Who a scope is open to, as a diff shows it: any client, or the clients of `choices` by id. */
export function useClientsValue(
  choices: ClientChoices | null
): (
  clients: AdminSchemas.AdminScope['clients'] | null
) => string | readonly string[] | null {
  const { t } = useTranslator();
  const clientText = useClientText(choices);
  return (clients) =>
    clients === ANY_CLIENT
      ? t('admin.scopes.clients.any')
      : (clients?.map(clientText) ?? null);
}

/**
 * The fields of a new scope, for its diff: the value, each locale's consent text, the sensitive
 * flag and the clients. A new catalog entry narrows: a client whose own scopes hold the value
 * gets it from then on only when the scope is open to it, so a list of clients tightens, and a
 * sensitive flag tightens; the rest is neutral.
 */
export function useNewScopeFields(
  choices: ClientChoices | null
): (draft: ScopeDraft) => DescribedField[] {
  const label = useScopeLabel();
  const clientsValue = useClientsValue(choices);
  return (draft) => [
    {
      path: 'scope',
      label: label('scope') ?? 'scope',
      before: null,
      after: draft.scope,
      direction: 'neutral',
    },
    ...draft.texts.map((row): DescribedField => ({
      path: `text.${row.locale}`,
      label: label(`text.${row.locale}`) ?? row.locale,
      before: null,
      after: row.text,
      direction: 'neutral',
    })),
    {
      path: 'sensitive',
      label: label('sensitive') ?? 'sensitive',
      before: null,
      after: draft.sensitive,
      direction: draft.sensitive ? 'tightening' : 'neutral',
    },
    {
      path: 'clients',
      label: label('clients') ?? 'clients',
      before: null,
      after: clientsValue(clientsOf(draft)),
      direction: draft.anyClient ? 'neutral' : 'tightening',
    },
  ];
}

/**
 * The admin API's preview of a scope's change (`scopes.preview`), as its diff shows it: the
 * consent text one row per locale that changes, and "any client" in words. Each row keeps the
 * preview's direction and class, and the whole keeps what the save needs.
 */
export function useScopePreview(
  choices: ClientChoices | null
): (preview: AdminSchemas.AdminChangePreview) => ChangePreviewData {
  const clientsValue = useClientsValue(choices);
  return (preview) => ({
    class: preview.class,
    approvalRequired: preview.approvalRequired,
    twoAdmin: preview.twoAdmin,
    eligibleApprovers: preview.eligibleApprovers,
    changes: preview.changes.flatMap((change) => {
      if (change.path === 'text') {
        const before = (change.before ?? {}) as Readonly<
          Record<string, string>
        >;
        const after = (change.after ?? {}) as Readonly<Record<string, string>>;
        return localesOf({ ...before, ...after })
          .filter((locale) => before[locale] !== after[locale])
          .map((locale) => ({
            ...change,
            path: `text.${locale}`,
            before: before[locale] ?? null,
            after: after[locale] ?? null,
          }));
      }
      if (change.path === 'clients') {
        return [
          {
            ...change,
            before: clientsValue(
              change.before as AdminSchemas.AdminScope['clients']
            ),
            after: clientsValue(
              change.after as AdminSchemas.AdminScope['clients']
            ),
          },
        ];
      }
      return [change];
    }),
  });
}

/** What the form of a scope found wrong, by section. */
interface ScopeErrors {
  readonly scope?: string;
  readonly texts?: string;
  readonly clients?: string;
}

/**
 * The form of a scope: for a new one its value; its consent text by locale, English always
 * among them and never removed; and, for a scope that is not a system scope, whether it is
 * sensitive and the clients it is open to, any client or the ones the picker lists. A system
 * scope's form changes its consent text alone.
 */
export function ScopeForm({
  heading,
  initial,
  creating,
  system,
  choices,
  locked,
  onReview,
  onCancel,
}: {
  readonly heading: string;
  readonly initial: ScopeDraft;
  /** Whether it creates the scope: only then it asks for its value. */
  readonly creating: boolean;
  /** Whether it is a system scope: its form changes the consent text alone. */
  readonly system: boolean;
  /** The realm's clients the client picker offers; `null` when the console could not read them. */
  readonly choices: ClientChoices | null;
  readonly locked: boolean;
  /** Opens the review of `draft`; answers `false` when it changes nothing, which the form then says. */
  readonly onReview: (draft: ScopeDraft) => boolean;
  readonly onCancel?: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [scope, setScope] = useState(initial.scope);
  const [texts, setTexts] = useState<readonly TextRow[]>(initial.texts);
  const [sensitive, setSensitive] = useState(initial.sensitive);
  const [anyClient, setAnyClient] = useState(initial.anyClient);
  const [clients, setClients] = useState<readonly string[]>(initial.clients);
  const [errors, setErrors] = useState<ScopeErrors>({});
  // The last Review changed nothing: the form says so, until the next one.
  const [unchanged, setUnchanged] = useState(false);
  const setRow = (index: number, row: TextRow) =>
    setTexts((current) =>
      current.map((entry, at) => (at === index ? row : entry))
    );

  const submit = (event: { preventDefault(): void }) => {
    event.preventDefault();
    if (locked) return;
    const typedScope = scope.trim();
    // A text is shown as stored: the admin API refuses spaces at either end, so they are trimmed.
    const rows = texts.map((row) => ({
      locale: row.locale.trim(),
      text: row.text.trim(),
    }));
    const locales = new Set(rows.map((row) => row.locale));
    const found: ScopeErrors = {
      scope:
        !creating ||
        (typedScope.length <= SCOPE_MAX_LENGTH &&
          SCOPE_PATTERN.test(typedScope) &&
          !isOwnScope(typedScope))
          ? undefined
          : t('admin.scopes.scope-invalid'),
      texts:
        rows.length <= LOCALES_MAX &&
        locales.size === rows.length &&
        rows[0]?.locale === FALLBACK_LOCALE &&
        rows.every(
          (row) =>
            row.locale.length <= LOCALE_MAX_LENGTH &&
            LOCALE_PATTERN.test(row.locale) &&
            row.text.length <= TEXT_MAX_LENGTH &&
            CONSENT_TEXT.test(row.text)
        )
          ? undefined
          : t('admin.scopes.texts-invalid', { count: TEXT_MAX_LENGTH }),
      clients:
        system ||
        anyClient ||
        (clients.length >= 1 && clients.length <= CLIENTS_MAX)
          ? undefined
          : t('admin.scopes.clients-invalid', { count: CLIENTS_MAX }),
    };
    setErrors(found);
    if (Object.values(found).some((error) => error !== undefined)) return;
    setUnchanged(
      !onReview({
        scope: creating ? typedScope : initial.scope,
        texts: rows,
        sensitive: system ? false : sensitive,
        anyClient: system ? true : anyClient,
        clients: system || anyClient ? [] : clients,
      })
    );
  };

  const textsHelp = `${id}-texts-help`;
  return (
    <form
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
      onSubmit={submit}
      noValidate
      aria-labelledby={`${id}-heading`}
    >
      <Heading level={2} id={`${id}-heading`}>
        {heading}
      </Heading>
      {creating ? (
        <TextField
          id={`${id}-scope`}
          label={t('admin.scopes.field.scope')}
          value={scope}
          onChange={setScope}
          maxLength={SCOPE_MAX_LENGTH}
          help={t('admin.scopes.scope-help')}
          error={errors.scope}
          mono
        />
      ) : null}
      {system ? <Text>{t('admin.scopes.system-form')}</Text> : null}
      <fieldset className="flex flex-col gap-3" aria-describedby={textsHelp}>
        <legend className="text-foreground mb-1 font-semibold">
          {t('admin.scopes.field.texts')}
        </legend>
        <p id={textsHelp} className="text-muted-foreground text-sm">
          {errors.texts === undefined ? (
            t('admin.scopes.texts-help', { count: TEXT_MAX_LENGTH })
          ) : (
            <span className="text-destructive">{errors.texts}</span>
          )}
        </p>
        {texts.map((row, index) =>
          index === 0 ? (
            <TextField
              key="fallback"
              id={`${id}-text-en`}
              label={t('admin.scopes.text.fallback')}
              value={row.text}
              onChange={(text) => setRow(index, { ...row, text })}
              maxLength={TEXT_MAX_LENGTH}
              invalid={errors.texts !== undefined}
            />
          ) : (
            <div
              key={index}
              className="flex flex-wrap items-end gap-2"
              data-text-row={index}
            >
              <div className="flex min-w-0 flex-col gap-1.5">
                <Label htmlFor={`${id}-locale-${index}`}>
                  {t('admin.scopes.text.locale', { count: index })}
                </Label>
                <Input
                  id={`${id}-locale-${index}`}
                  value={row.locale}
                  maxLength={LOCALE_MAX_LENGTH}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(event) =>
                    setRow(index, { ...row, locale: event.target.value })
                  }
                  aria-invalid={errors.texts === undefined ? undefined : true}
                  className="max-w-32 font-mono"
                />
              </div>
              <div className="flex min-w-0 grow flex-col gap-1.5">
                <Label htmlFor={`${id}-text-${index}`}>
                  {t('admin.scopes.text.text', { count: index })}
                </Label>
                <Input
                  id={`${id}-text-${index}`}
                  value={row.text}
                  maxLength={TEXT_MAX_LENGTH}
                  autoComplete="off"
                  onChange={(event) =>
                    setRow(index, { ...row, text: event.target.value })
                  }
                  aria-invalid={errors.texts === undefined ? undefined : true}
                  className="sm:max-w-96"
                />
              </div>
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  setTexts((current) => current.filter((_, at) => at !== index))
                }
                aria-label={t('admin.scopes.text.remove-label', {
                  count: index,
                })}
              >
                {t('admin.scopes.text.remove')}
              </Button>
            </div>
          )
        )}
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={texts.length >= LOCALES_MAX}
            onClick={() =>
              setTexts((current) => [...current, { locale: '', text: '' }])
            }
          >
            {t('admin.scopes.text.add')}
          </Button>
        </div>
      </fieldset>
      {system ? null : (
        <>
          <NativeCheckbox
            checked={sensitive}
            onChange={setSensitive}
            description={t('admin.scopes.sensitive-help')}
          >
            {t('admin.scopes.field.sensitive')}
          </NativeCheckbox>
          <fieldset
            className="flex flex-col gap-3"
            aria-describedby={`${id}-clients-help`}
          >
            <legend className="text-foreground mb-1 font-semibold">
              {t('admin.scopes.field.clients')}
            </legend>
            <p
              id={`${id}-clients-help`}
              className="text-muted-foreground text-sm"
            >
              {errors.clients === undefined ? (
                t('admin.scopes.clients-help')
              ) : (
                <span className="text-destructive">{errors.clients}</span>
              )}
            </p>
            <Choice
              id={`${id}-any`}
              name={`${id}-open-to`}
              checked={anyClient}
              onChange={() => setAnyClient(true)}
            >
              {t('admin.scopes.clients.any-option')}
            </Choice>
            <Choice
              id={`${id}-listed`}
              name={`${id}-open-to`}
              checked={!anyClient}
              onChange={() => setAnyClient(false)}
            >
              {t('admin.scopes.clients.listed-option')}
            </Choice>
            {anyClient ? null : (
              <ClientPicker
                choices={choices}
                picked={clients}
                onChange={setClients}
              />
            )}
          </fieldset>
        </>
      )}
      {unchanged ? (
        <p role="status" className="text-muted-foreground text-sm">
          {t('admin.realm-roles.unchanged')}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
        {onCancel === undefined ? null : (
          <Button type="button" variant="outline" onClick={onCancel}>
            {t('admin.administration.cancel')}
          </Button>
        )}
      </div>
    </form>
  );
}

/** One native radio button with its label: see `NativeSelect` for why it is native. */
export function Choice({
  id,
  name,
  checked,
  onChange,
  children,
}: {
  readonly id: string;
  readonly name: string;
  readonly checked: boolean;
  readonly onChange: () => void;
  readonly children: string;
}) {
  return (
    <div className="flex items-start gap-2">
      <input
        id={id}
        type="radio"
        name={name}
        checked={checked}
        onChange={onChange}
        className="accent-primary mt-0.5 size-5 shrink-0"
      />
      <label htmlFor={id} className="text-foreground text-sm font-medium">
        {children}
      </label>
    </div>
  );
}

/** One text field of a form, with its help and its error. */
export function TextField({
  id,
  label,
  value,
  onChange,
  maxLength,
  help,
  error,
  invalid = false,
  mono = false,
}: {
  readonly id: string;
  readonly label: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly maxLength: number;
  readonly help?: string;
  readonly error?: string;
  /** Marked invalid by an error said elsewhere, such as its fieldset's. */
  readonly invalid?: boolean;
  readonly mono?: boolean;
}) {
  const described = [
    error === undefined ? null : `${id}-error`,
    help === undefined ? null : `${id}-help`,
  ]
    .filter((entry): entry is string => entry !== null)
    .join(' ');
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        value={value}
        maxLength={maxLength}
        autoComplete="off"
        spellCheck={false}
        onChange={(event) => onChange(event.target.value)}
        aria-describedby={described === '' ? undefined : described}
        aria-invalid={error === undefined && !invalid ? undefined : true}
        className={mono ? 'font-mono sm:max-w-96' : 'sm:max-w-96'}
      />
      {error === undefined ? null : (
        <p id={`${id}-error`} className="text-destructive text-sm">
          {error}
        </p>
      )}
      {help === undefined ? null : (
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {help}
        </p>
      )}
    </div>
  );
}

/** Enter in a picker's field does its own work, never the form's Review. */
function holdEnter(event: KeyboardEvent<HTMLInputElement>, then?: () => void) {
  if (event.key !== 'Enter') return;
  event.preventDefault();
  then?.();
}

/**
 * The client picker: the clients a scope is open to, each taken out from here; a search of the
 * realm's clients (`clients.list`, as the page loaded them), by client_id or name, each found
 * one added from here; and a field for any client_id, such as the https URL of a client
 * registered from a Client ID Metadata Document, which the realm's list does not hold.
 */
export function ClientPicker({
  choices,
  picked,
  onChange,
}: {
  readonly choices: ClientChoices | null;
  readonly picked: readonly string[];
  readonly onChange: (picked: readonly string[]) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [query, setQuery] = useState('');
  const [typed, setTyped] = useState('');
  const [typedError, setTypedError] = useState<string | undefined>();
  const known = new Map(
    (choices?.clients ?? []).map((client) => [client.clientId, client])
  );
  const phrase = query.trim().toLowerCase();
  const matching = (choices?.clients ?? []).filter(
    (client) =>
      !picked.includes(client.clientId) &&
      (phrase === '' ||
        client.clientId.toLowerCase().includes(phrase) ||
        client.name.toLowerCase().includes(phrase))
  );
  const shown = matching.slice(0, PICKER_LIMIT);
  const full = picked.length >= CLIENTS_MAX;
  const add = (clientId: string) => {
    if (!picked.includes(clientId) && !full) onChange([...picked, clientId]);
  };
  const addTyped = () => {
    const clientId = typed.trim();
    if (
      clientId === '' ||
      clientId.length > CLIENT_ID_MAX_LENGTH ||
      UNSHOWABLE.test(clientId) ||
      full
    ) {
      setTypedError(
        t('admin.scopes.picker.typed-invalid', { count: CLIENTS_MAX })
      );
      return;
    }
    if (picked.includes(clientId)) {
      setTypedError(t('admin.scopes.picker.typed-picked'));
      return;
    }
    setTypedError(undefined);
    setTyped('');
    add(clientId);
  };
  return (
    <div className="flex flex-col gap-4">
      {picked.length === 0 ? (
        <Text>{t('admin.scopes.picker.none-picked')}</Text>
      ) : (
        <ul
          className="flex flex-col gap-2"
          aria-label={t('admin.scopes.picker.picked')}
        >
          {picked.map((clientId) => {
            const client = known.get(clientId);
            return (
              <li
                key={clientId}
                className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
                data-picked={clientId}
              >
                <span className="flex min-w-0 flex-col gap-0.5">
                  <code className="font-mono text-sm break-all">
                    {clientId}
                  </code>
                  {client === undefined ? null : (
                    <>
                      <Text as="span" size="sm" tone="muted">
                        {client.name}
                      </Text>
                      <UnverifiedName origin={client.origin} />
                    </>
                  )}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() =>
                    onChange(picked.filter((entry) => entry !== clientId))
                  }
                  aria-label={t('admin.scopes.picker.remove-label', {
                    client: clientId,
                  })}
                >
                  {t('admin.scopes.picker.remove')}
                </Button>
              </li>
            );
          })}
        </ul>
      )}
      {choices === null ? (
        <Text>{t('admin.scopes.picker.unreadable')}</Text>
      ) : (
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-q`}>{t('admin.scopes.picker.query')}</Label>
            <Input
              id={`${id}-q`}
              type="search"
              value={query}
              autoComplete="off"
              spellCheck={false}
              maxLength={CLIENT_ID_MAX_LENGTH}
              onChange={(event) => setQuery(event.target.value)}
              onKeyDown={(event) => holdEnter(event)}
              aria-describedby={`${id}-q-help`}
              className="sm:max-w-96"
            />
            <p id={`${id}-q-help`} className="text-muted-foreground text-sm">
              {choices.more
                ? t('admin.scopes.picker.help-more', {
                    count: choices.clients.length,
                  })
                : t('admin.scopes.picker.help')}
            </p>
          </div>
          {shown.length === 0 ? (
            <Text data-empty>
              {phrase === ''
                ? t('admin.scopes.picker.all-picked')
                : t('admin.scopes.picker.no-match', { phrase: query.trim() })}
            </Text>
          ) : (
            <ul
              className="flex flex-col gap-2"
              aria-label={t('admin.scopes.picker.found')}
            >
              {shown.map((client) => (
                <li
                  key={client.clientId}
                  className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
                  data-found={client.clientId}
                >
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="break-all">{client.name}</span>
                    <code className="text-muted-foreground font-mono text-sm break-all">
                      {client.clientId}
                    </code>
                    <UnverifiedName origin={client.origin} />
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={full}
                    onClick={() => add(client.clientId)}
                    aria-label={t('admin.scopes.picker.add-label', {
                      client: client.clientId,
                    })}
                  >
                    {t('admin.scopes.picker.add')}
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {matching.length > shown.length ? (
            <Text>
              {t('admin.scopes.picker.more', { count: PICKER_LIMIT })}
            </Text>
          ) : null}
        </div>
      )}
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${id}-typed`}>{t('admin.scopes.picker.typed')}</Label>
        <div className="flex flex-wrap items-start gap-2">
          <Input
            id={`${id}-typed`}
            value={typed}
            autoComplete="off"
            spellCheck={false}
            maxLength={CLIENT_ID_MAX_LENGTH}
            onChange={(event) => setTyped(event.target.value)}
            onKeyDown={(event) => holdEnter(event, addTyped)}
            aria-describedby={
              typedError === undefined
                ? `${id}-typed-help`
                : `${id}-typed-error ${id}-typed-help`
            }
            aria-invalid={typedError === undefined ? undefined : true}
            className="font-mono sm:max-w-96"
          />
          <Button type="button" variant="outline" onClick={addTyped}>
            {t('admin.scopes.picker.typed-add')}
          </Button>
        </div>
        {typedError === undefined ? null : (
          <p id={`${id}-typed-error`} className="text-destructive text-sm">
            {typedError}
          </p>
        )}
        <p id={`${id}-typed-help`} className="text-muted-foreground text-sm">
          {t('admin.scopes.picker.typed-help')}
        </p>
      </div>
    </div>
  );
}

/** The note under a client's name that no operator gave it: who registered the client. */
function UnverifiedName({ origin }: { readonly origin: ClientOrigin }) {
  const { t } = useTranslator();
  if (origin === 'operator') return null;
  return (
    <span className="text-sm font-medium" data-unverified={origin}>
      {t('admin.scopes.picker.unverified', { origin })}
    </span>
  );
}

/** Who a scope is open to: any client, or its client_ids, each as code. */
export function OpenTo({
  clients,
}: {
  readonly clients: AdminSchemas.AdminScope['clients'];
}) {
  const { t } = useTranslator();
  if (clients === ANY_CLIENT) return <>{t('admin.scopes.clients.any')}</>;
  return (
    <ul className="flex flex-col gap-1">
      {clients.map((clientId) => (
        <li key={clientId}>
          <code className="font-mono break-all">{clientId}</code>
        </li>
      ))}
    </ul>
  );
}

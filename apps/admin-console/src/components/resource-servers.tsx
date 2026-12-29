import type { AdminSchemas } from '@qauth-labs/admin';
import { Button, Heading, Input, Label, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ChangePreviewData } from '@qauth-labs/ui/interactive';
import { useId, useState } from 'react';

import type { ConsoleView } from '../server/console-data';
import type { ResourceServerStatus } from '../server/resource-servers';
import type { ClientChoices } from '../server/scopes';
import { NativeCheckbox } from './administration';
import {
  ANY_CLIENT,
  Choice,
  ClientPicker,
  FALLBACK_LOCALE,
  localesOf,
  TextField,
  useClientText,
} from './scopes';
import { accountLabel, userPath, usersHref } from './users';

/**
 * WHAT THE RESOURCE SERVER SCREENS SHARE (#705, ADR-020 §3): the address of
 * a resource server's page, the names of its states, its form (its name, the
 * scopes it defines with their English consent text and sensitive flag, and
 * who may ask for them), and how a change of it is shown in its diff.
 *
 * The resource indicator never changes: the admin API refuses a change of
 * it, and a new indicator is a new resource server. A scope's consent text
 * in another language than English is kept as it is: the form changes the
 * English one, as the developer portal's form does.
 *
 * The form checks what it can say plainly, as the admin API takes it, so a
 * value it would refuse rarely reaches a review; the admin API checks the
 * rest, and the review shows its refusal.
 */

/** The page of one resource server. */
export const resourceServerPath = (id: string) =>
  `/resource-servers/${encodeURIComponent(id)}`;

/** The longest name. */
const NAME_MAX_LENGTH = 200;
/** The most scopes one resource server defines. */
const SCOPES_MAX = 64;
/** The longest scope value. */
const SCOPE_MAX_LENGTH = 128;
/** The longest consent text. */
const TEXT_MAX_LENGTH = 280;
/** The most clients one resource server is open to by name. */
const CLIENTS_MAX = 100;

/** RFC 6749 §3.3 scope characters, without `"`, `\`, `<` and `>`: the admin API's scope alphabet. */
const SCOPE_PATTERN = /^[!#$%&'()*+,\-./0-9:;=?@A-Z[\]^_`a-z{|}~]+$/;
/** A display value: no `<` or `>`, no control or invisible character, no space at either end. */
const DISPLAY_TEXT =
  /^[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0](?:[^<>\p{C}\p{Zl}\p{Zp}\u115F\u1160\u3164\uFFA0]*[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0])?$/u;
/** QAuth's own scopes, which a resource server never defines. */
const QAUTH_SCOPES: ReadonlySet<string> = new Set([
  'openid',
  'profile',
  'email',
  'offline_access',
]);

/** Whether `scope` is one of QAuth's own: OpenID Connect's, an agent mode or `qauth:`, in any case. */
function isQauthScope(scope: string): boolean {
  const folded = scope.toLowerCase();
  return (
    QAUTH_SCOPES.has(folded) ||
    folded.startsWith('agent:') ||
    folded.startsWith('qauth:')
  );
}

/** What a resource server is called on a page: its name, or its indicator when it has none. */
export const resourceServerTitle = (
  server: Pick<AdminSchemas.AdminResourceServer, 'name' | 'resource'>
) => server.name ?? server.resource;

/** A state's name. Each key is written out, so the catalog check reads it. */
export function useResourceServerStatusName(): (
  status: ResourceServerStatus
) => string {
  const { t } = useTranslator();
  return (status) => {
    switch (status) {
      case 'pending':
        return t('admin.resource-servers.status.pending');
      case 'approved':
        return t('admin.resource-servers.status.approved');
      case 'rejected':
        return t('admin.resource-servers.status.rejected');
      case 'disabled':
        return t('admin.resource-servers.status.disabled');
    }
  };
}

/** A field's name in a diff, by its path, or `undefined` for one the screens do not name. */
export function useResourceServerLabel(): (path: string) => string | undefined {
  const { t } = useTranslator();
  return (path) => {
    switch (path) {
      case 'status':
        return t('admin.resource-servers.field.status');
      case 'scopes':
        return t('admin.resource-servers.field.scopes');
      case 'clients':
        return t('admin.resource-servers.field.clients');
      case 'accessTokenSigningAlg':
        return t('admin.resource-servers.field.algorithm');
      case 'name':
        return t('admin.resource-servers.field.name');
      case 'resource':
        return t('admin.resource-servers.field.resource');
      default:
        return undefined;
    }
  };
}

/** One scope as a diff or a page shows it: the value, its English text, and whether it is sensitive. */
export function useScopeEntryText(): (
  entry: AdminSchemas.AdminResourceServerScope
) => string {
  const { t } = useTranslator();
  return (entry) => {
    const text = entry.text[FALLBACK_LOCALE] ?? '';
    return entry.sensitive
      ? t('admin.resource-servers.scope-entry-sensitive', {
          scope: entry.scope,
          consent: text,
        })
      : t('admin.resource-servers.scope-entry', {
          scope: entry.scope,
          consent: text,
        });
  };
}

/** Who may ask for the scopes, as a diff shows it: any client, or the clients of `choices` by id. */
function useClientsValue(
  choices: ClientChoices | null
): (
  clients: AdminSchemas.AdminResourceServer['clients'] | null
) => string | readonly string[] | null {
  const { t } = useTranslator();
  const clientText = useClientText(choices);
  return (clients) =>
    clients === ANY_CLIENT
      ? t('admin.resource-servers.clients.any')
      : (clients?.map(clientText) ?? null);
}

/** The admin API's preview of a resource server change, each value in words. */
export function useResourceServerPreview(
  choices: ClientChoices | null
): (preview: AdminSchemas.AdminChangePreview) => ChangePreviewData {
  const statusName = useResourceServerStatusName();
  const scopeText = useScopeEntryText();
  const clientsValue = useClientsValue(choices);
  const { t } = useTranslator();
  const valueOf = (path: string, value: unknown): unknown => {
    switch (path) {
      case 'status':
        return typeof value === 'string'
          ? statusName(value as ResourceServerStatus)
          : value;
      case 'scopes':
        return Array.isArray(value)
          ? (value as AdminSchemas.AdminResourceServerScope[]).map(scopeText)
          : value;
      case 'clients':
        return clientsValue(
          value as AdminSchemas.AdminResourceServer['clients'] | null
        );
      case 'accessTokenSigningAlg':
        return value === null
          ? t('admin.resource-servers.algorithm.realm')
          : value;
      default:
        return value;
    }
  };
  return (preview) => ({
    class: preview.class,
    approvalRequired: preview.approvalRequired,
    twoAdmin: preview.twoAdmin,
    eligibleApprovers: preview.eligibleApprovers,
    changes: preview.changes.map((change) => ({
      ...change,
      before: valueOf(change.path, change.before),
      after: valueOf(change.path, change.after),
    })),
  });
}

/** One scope of the form: its value, its English text, whether it is sensitive, and its other texts, kept. */
export interface ScopeRow {
  readonly scope: string;
  readonly text: string;
  readonly sensitive: boolean;
  /** Its consent text in the other languages, kept as stored. */
  readonly others: Readonly<Record<string, string>>;
}

/** What the form of a resource server holds. */
export interface ResourceServerDraft {
  readonly name: string;
  readonly scopes: readonly ScopeRow[];
  readonly anyClient: boolean;
  readonly clients: readonly string[];
}

/** The form's start: the resource server as stored. */
export function resourceServerDraftOf(
  server: AdminSchemas.AdminResourceServer
): ResourceServerDraft {
  return {
    name: server.name ?? '',
    scopes: server.scopes.map((entry) => ({
      scope: entry.scope,
      text: entry.text[FALLBACK_LOCALE] ?? '',
      sensitive: entry.sensitive,
      others: Object.fromEntries(
        Object.entries(entry.text).filter(
          ([locale]) => locale !== FALLBACK_LOCALE
        )
      ),
    })),
    anyClient: server.clients === ANY_CLIENT,
    clients: server.clients === ANY_CLIENT ? [] : [...server.clients],
  };
}

/** A scope list as JSON with each text's locales in order, so two lists compare by what they hold. */
const canonicalScopes = (
  scopes: readonly AdminSchemas.AdminResourceServerScope[]
) =>
  JSON.stringify(
    scopes.map((entry) => ({
      scope: entry.scope,
      text: localesOf(entry.text).map((locale) => [locale, entry.text[locale]]),
      sensitive: entry.sensitive,
    }))
  );

/** The merge patch that takes `server` to `draft`: only the members it changes. */
export function resourceServerPatchOf(
  server: AdminSchemas.AdminResourceServer,
  draft: ResourceServerDraft
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  const name = draft.name.trim();
  const storedName = server.name ?? '';
  if (name !== storedName) patch['name'] = name === '' ? null : name;
  const scopes = draft.scopes.map((row) => ({
    scope: row.scope,
    text: { [FALLBACK_LOCALE]: row.text, ...row.others },
    sensitive: row.sensitive,
  }));
  if (canonicalScopes(scopes) !== canonicalScopes(server.scopes))
    patch['scopes'] = scopes;
  const clients = draft.anyClient ? ANY_CLIENT : [...draft.clients];
  if (JSON.stringify(clients) !== JSON.stringify(server.clients))
    patch['clients'] = clients;
  return patch;
}

/** What the form of a resource server found wrong, by section. */
interface FormErrors {
  readonly name?: string;
  readonly scopes?: string;
  readonly clients?: string;
}

/**
 * The form of a resource server: its name; the scopes it defines, each with its value, what a
 * user is asked to allow in English and whether it is sensitive, one at least; and who may ask
 * for them, any client or the ones the picker lists.
 */
export function ResourceServerForm({
  heading,
  initial,
  choices,
  locked,
  onReview,
}: {
  readonly heading: string;
  readonly initial: ResourceServerDraft;
  /** The realm's clients the client picker offers; `null` when the console could not read them. */
  readonly choices: ClientChoices | null;
  readonly locked: boolean;
  /** Opens the review of `draft`; answers `false` when it changes nothing, which the form then says. */
  readonly onReview: (draft: ResourceServerDraft) => boolean;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [name, setName] = useState(initial.name);
  const [scopes, setScopes] = useState<readonly ScopeRow[]>(initial.scopes);
  const [anyClient, setAnyClient] = useState(initial.anyClient);
  const [clients, setClients] = useState<readonly string[]>(initial.clients);
  const [errors, setErrors] = useState<FormErrors>({});
  const [unchanged, setUnchanged] = useState(false);
  const setRow = (index: number, row: ScopeRow) =>
    setScopes((current) =>
      current.map((entry, at) => (at === index ? row : entry))
    );

  const submit = (event: { preventDefault(): void }) => {
    event.preventDefault();
    if (locked) return;
    const typedName = name.trim();
    // A value is stored as shown: the admin API refuses spaces at either end, so they are trimmed.
    const rows = scopes.map((row) => ({
      ...row,
      scope: row.scope.trim(),
      text: row.text.trim(),
    }));
    const values = new Set(rows.map((row) => row.scope));
    const found: FormErrors = {
      name:
        typedName === '' ||
        (typedName.length <= NAME_MAX_LENGTH && DISPLAY_TEXT.test(typedName))
          ? undefined
          : t('admin.resource-servers.name-invalid', {
              count: NAME_MAX_LENGTH,
            }),
      scopes:
        rows.length >= 1 &&
        rows.length <= SCOPES_MAX &&
        values.size === rows.length &&
        rows.every(
          (row) =>
            row.scope.length <= SCOPE_MAX_LENGTH &&
            SCOPE_PATTERN.test(row.scope) &&
            !isQauthScope(row.scope) &&
            row.text.length <= TEXT_MAX_LENGTH &&
            DISPLAY_TEXT.test(row.text)
        )
          ? undefined
          : t('admin.resource-servers.scopes-invalid', { count: SCOPES_MAX }),
      clients:
        anyClient || (clients.length >= 1 && clients.length <= CLIENTS_MAX)
          ? undefined
          : t('admin.resource-servers.clients-invalid', { count: CLIENTS_MAX }),
    };
    setErrors(found);
    if (Object.values(found).some((error) => error !== undefined)) return;
    setUnchanged(
      !onReview({
        name: typedName,
        scopes: rows,
        anyClient,
        clients: anyClient ? [] : clients,
      })
    );
  };

  const scopesHelp = `${id}-scopes-help`;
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
      <TextField
        id={`${id}-name`}
        label={t('admin.resource-servers.field.name')}
        value={name}
        onChange={setName}
        maxLength={NAME_MAX_LENGTH}
        help={t('admin.resource-servers.name-help')}
        error={errors.name}
      />
      <fieldset className="flex flex-col gap-3" aria-describedby={scopesHelp}>
        <legend className="text-foreground mb-1 font-semibold">
          {t('admin.resource-servers.field.scopes')}
        </legend>
        <p id={scopesHelp} className="text-muted-foreground text-sm">
          {errors.scopes === undefined ? (
            t('admin.resource-servers.scopes-help', { count: TEXT_MAX_LENGTH })
          ) : (
            <span className="text-destructive">{errors.scopes}</span>
          )}
        </p>
        {scopes.map((row, index) => {
          const number = index + 1;
          const others = Object.keys(row.others);
          return (
            <div
              key={index}
              className="border-border flex flex-col gap-2 border-b pb-3"
              data-scope-row={index}
            >
              <div className="flex flex-wrap items-end gap-2">
                <div className="flex min-w-0 flex-col gap-1.5">
                  <Label htmlFor={`${id}-scope-${index}`}>
                    {t('admin.resource-servers.scope.value', { count: number })}
                  </Label>
                  <Input
                    id={`${id}-scope-${index}`}
                    value={row.scope}
                    maxLength={SCOPE_MAX_LENGTH}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) =>
                      setRow(index, { ...row, scope: event.target.value })
                    }
                    aria-invalid={
                      errors.scopes === undefined ? undefined : true
                    }
                    className="font-mono sm:max-w-64"
                  />
                </div>
                <div className="flex min-w-0 grow flex-col gap-1.5">
                  <Label htmlFor={`${id}-text-${index}`}>
                    {t('admin.resource-servers.scope.text', { count: number })}
                  </Label>
                  <Input
                    id={`${id}-text-${index}`}
                    value={row.text}
                    maxLength={TEXT_MAX_LENGTH}
                    autoComplete="off"
                    onChange={(event) =>
                      setRow(index, { ...row, text: event.target.value })
                    }
                    aria-invalid={
                      errors.scopes === undefined ? undefined : true
                    }
                    className="sm:max-w-96"
                  />
                </div>
                <Button
                  type="button"
                  variant="outline"
                  disabled={scopes.length <= 1}
                  onClick={() =>
                    setScopes((current) =>
                      current.filter((_, at) => at !== index)
                    )
                  }
                  aria-label={t('admin.resource-servers.scope.remove-label', {
                    count: number,
                  })}
                >
                  {t('admin.resource-servers.scope.remove')}
                </Button>
              </div>
              <NativeCheckbox
                checked={row.sensitive}
                onChange={(sensitive) => setRow(index, { ...row, sensitive })}
              >
                {t('admin.resource-servers.scope.sensitive', { count: number })}
              </NativeCheckbox>
              {others.length === 0 ? null : (
                <Text size="sm" tone="muted">
                  {t('admin.resource-servers.scope.other-texts', {
                    languages: others.join(', '),
                  })}
                </Text>
              )}
            </div>
          );
        })}
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={scopes.length >= SCOPES_MAX}
            onClick={() =>
              setScopes((current) => [
                ...current,
                { scope: '', text: '', sensitive: false, others: {} },
              ])
            }
          >
            {t('admin.resource-servers.scope.add')}
          </Button>
        </div>
      </fieldset>
      <fieldset
        className="flex flex-col gap-3"
        aria-describedby={`${id}-clients-help`}
      >
        <legend className="text-foreground mb-1 font-semibold">
          {t('admin.resource-servers.field.clients')}
        </legend>
        <p id={`${id}-clients-help`} className="text-muted-foreground text-sm">
          {errors.clients === undefined ? (
            t('admin.resource-servers.clients-help')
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
          {t('admin.resource-servers.clients.any-option')}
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
      {unchanged ? (
        <p role="status" className="text-muted-foreground text-sm">
          {t('admin.realm-roles.unchanged')}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
      </div>
    </form>
  );
}

/** Who may ask for a resource server's scopes: any client, or its client_ids, each as code. */
export function ResourceServerClients({
  clients,
}: {
  readonly clients: AdminSchemas.AdminResourceServer['clients'];
}) {
  const { t } = useTranslator();
  if (clients === ANY_CLIENT)
    return <>{t('admin.resource-servers.clients.any')}</>;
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

/**
 * Who registered a resource server: the developer's account, linked to its page and named as the
 * account screens name it (its id when the console could not read it), or an operator.
 */
export function ResourceServerOwner({
  owner,
  account,
  view,
  labelled = true,
}: {
  readonly owner: string | null;
  readonly account: AdminSchemas.AdminUserDetail | null | undefined;
  readonly view: ConsoleView;
  /** Whether it says "Registered by" first: not where a label says so already. */
  readonly labelled?: boolean;
}) {
  const { t } = useTranslator();
  if (owner === null) {
    return (
      <>
        {labelled
          ? t('admin.resource-servers.owner.operator')
          : t('admin.resource-servers.owner.operator-alone')}
      </>
    );
  }
  return (
    <>
      {labelled ? `${t('admin.resource-servers.owner.developer')} ` : null}
      <Link href={usersHref(view, userPath(owner))} className="wrap-anywhere">
        {account === undefined || account === null
          ? owner
          : accountLabel(account)}
      </Link>
    </>
  );
}

import { Alert, Button, Heading, Input, Label, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import {
  type FormEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';

import type { ConsoleView } from '../server/console-data';
import type { DescribedField, RefusedResult } from './administration';
import { EmptyState } from './empty-state';

/**
 * WHAT THE REALM SCREENS SHARE (#1505, ADR-019 Decisions 1 and 11): the form
 * of a new realm and of a paired sandbox, the form of an endpoint host, what
 * the admin API's refusal of each says on its field, and the operator-realm
 * split a deployment in simple mode needs before a second realm.
 */

/** Where docs.qauth.dev explains the operator-realm split. */
const SPLIT_DOCS =
  'https://docs.qauth.dev/operate/realm-file/#split-the-operator-realm';

/** The longest name and issuer the admin API takes, and the longest host name there is. */
const MAX_NAME_LENGTH = 255;
const MAX_ISSUER_LENGTH = 2048;
const MAX_HOST_LENGTH = 253;

/** A realm's page. */
export function realmPath(id: string): string {
  return `/realms/${encodeURIComponent(id)}`;
}

/** The console's pages for the realm `realmId`: its overview, with the realm picked. */
export function realmConsoleHref(
  view: Pick<ConsoleView, 'realm'>,
  realmId: string
): string {
  return realmId === view.realm.id
    ? '/'
    : `/?${new URLSearchParams({ realm: realmId })}`;
}

/** The command that splits the operator realm `realmId` off, with example values for the new one. */
export function splitCommand(realmId: string): string {
  return `qauth realm split --realm ${realmId} \\
  --name operator --new-issuer https://admin.example.com --wait \\
  --reason "Give the operator realm a host of its own"`;
}

/**
 * The next step while the operator realm is the only one listed (ADR-019 Decision 1): split it
 * off, with the command to copy, before a second realm. `children` is what else the page offers.
 */
export function SplitFirst({
  view,
  children,
}: {
  readonly view: ConsoleView;
  readonly children?: ReactNode;
}) {
  const { t } = useTranslator();
  return (
    <div data-split-first className="flex flex-col gap-3">
      <EmptyState
        heading={t('admin.realms.split.heading')}
        body={t('admin.realms.split.body', { realm: view.realm.name })}
        snippet={{
          label: t('admin.realms.split.snippet'),
          code: splitCommand(view.realm.id),
        }}
        guide={{ href: SPLIT_DOCS, label: t('admin.realms.split.guide') }}
      />
      {children}
    </div>
  );
}

/** What a realm-local admin sees in place of a realm screen. */
export function RealmsOperatorOnly() {
  const { t } = useTranslator();
  return <Alert variant="info">{t('admin.realms.operator-only')}</Alert>;
}

/** Whether a realm answers requests, as the screens say it. */
export function useRealmStateName(): (enabled: boolean) => string {
  const { t } = useTranslator();
  return (enabled) =>
    enabled ? t('admin.realms.enabled') : t('admin.realms.disabled');
}

/** The name and the issuer of a new realm, or of a new sandbox, as typed. */
export interface RealmDraft {
  readonly name: string;
  readonly issuer: string;
}

export const NO_REALM: RealmDraft = { name: '', issuer: '' };

/** What is wrong with a draft, by field. */
export type RealmProblems = Partial<Record<keyof RealmDraft, string>>;

/** The issuer's host as its realm would hold it, or `null` when the text is no URL. */
export function issuerHostOf(issuer: string): string | null {
  if (!URL.canParse(issuer)) return null;
  const { hostname } = new URL(issuer);
  return hostname === '' ? null : hostname;
}

/** Why an issuer cannot be one: what the browser can tell without asking the admin API. */
export type IssuerFault =
  | 'required'
  | 'not-a-url'
  | 'not-https'
  | 'not-an-origin'
  | 'wildcard'
  | 'ip-address';

/**
 * What keeps `issuer` from being a realm's issuer, or `undefined`. Creating a realm asks the admin
 * for a passkey before the admin API reads the issuer, so the form says what it can tell first.
 * The admin API decides the rest, and all of it again.
 */
export function issuerFaultOf(issuer: string): IssuerFault | undefined {
  if (issuer === '') return 'required';
  if (issuer.includes('*')) return 'wildcard';
  const host = issuerHostOf(issuer);
  // `https:auth.example.com` parses as a URL too, and is no issuer.
  if (host === null || !issuer.includes('://') || /[\s\\]/.test(issuer))
    return 'not-a-url';
  const url = new URL(issuer);
  const local = host === 'localhost' || host.endsWith('.localhost');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local))
    return 'not-https';
  if (/^\[|^\d+(?:\.\d+){3}$/.test(host)) return 'ip-address';
  // The origin alone: no slash at its end, path, query, fragment, user name or password. A
  // default port left in (`:443`) is the admin API's to judge, as the host's spelling is.
  const rest = issuer.slice(issuer.indexOf('://') + 3);
  if (/[/?#@]/.test(rest)) return 'not-an-origin';
  return undefined;
}

/** An issuer fault in words. Each key is written out, so the catalog check reads it. */
export function useIssuerFaultText(): (fault: IssuerFault) => string {
  const { t } = useTranslator();
  return (fault) => {
    switch (fault) {
      case 'required':
        return t('admin.realms.issuer.required');
      case 'not-a-url':
        return t('admin.realms.issuer.not-a-url');
      case 'not-https':
        return t('admin.realms.issuer.not-https');
      case 'not-an-origin':
        return t('admin.realms.issuer.not-an-origin');
      case 'wildcard':
        return t('admin.realms.issuer.wildcard');
      case 'ip-address':
        return t('admin.realms.issuer.ip-address');
    }
  };
}

/** The messages a refusal gives for the request's member at `pointer`, joined, or `undefined`. */
function issuesAt(result: RefusedResult, pointer: string): string | undefined {
  const messages = (result.issues ?? [])
    .filter((issue) => issue.pointer === pointer)
    .map((issue) => issue.message);
  return messages.length === 0 ? undefined : messages.join(' ');
}

/** What a refused change says: on its fields, or above the form when it is no field's. */
export interface RealmRefusal {
  readonly problems: RealmProblems;
  readonly notice?: string;
}

/**
 * What the admin API's refusal of a new realm, or of a new sandbox, says, or `undefined` for one
 * the review shows itself. The admin API names the member at fault in a `422`. A `409` that says
 * a value is taken names none, so a name among the realms the admin sees is told on the name, and
 * any other on the issuer.
 */
export function useRealmRefusal(
  view: Pick<ConsoleView, 'realms'>,
  conflict: string
): (result: RefusedResult, draft: RealmDraft) => RealmRefusal | undefined {
  const { t } = useTranslator();
  return (result, draft) => {
    if (result.status === 422) {
      const name = issuesAt(result, '/name');
      const issuer = issuesAt(result, '/issuer');
      if (name === undefined && issuer === undefined) return undefined;
      return {
        problems: {
          ...(name === undefined ? {} : { name }),
          ...(issuer === undefined ? {} : { issuer }),
        },
      };
    }
    if (result.status !== 409) return undefined;
    if (result.code !== 'already_exists')
      return { problems: {}, notice: conflict };
    return view.realms.some((realm) => realm.name === draft.name)
      ? { problems: { name: t('admin.realms.name.taken') } }
      : { problems: { issuer: t('admin.realms.issuer.taken') } };
  };
}

/** What the admin API's refusal of an endpoint host says on the field, or `undefined`. */
export function useHostRefusal(): (
  result: RefusedResult
) => string | undefined {
  const { t } = useTranslator();
  return (result) => {
    if (result.status === 409 && result.code === 'already_exists') {
      return t('admin.realms.host.taken');
    }
    if (result.status === 422)
      return issuesAt(result, '/host') ?? t('admin.realms.host.refused');
    // The request's own shape: an empty host, or one longer than any host.
    if (result.status === 400) return t('admin.realms.host.refused');
    return undefined;
  };
}

/** The fields a new realm's review shows: its name, its issuer and the issuer host, permanent from then on. */
export function useNewRealmFields(): (draft: RealmDraft) => DescribedField[] {
  const { t } = useTranslator();
  return (draft) => [
    {
      path: 'name',
      label: t('admin.realms.field.name'),
      before: null,
      after: draft.name,
      direction: 'neutral',
    },
    {
      path: 'issuer',
      label: t('admin.realms.field.issuer'),
      before: null,
      after: draft.issuer,
      direction: 'loosening',
    },
    {
      path: 'issuerHost',
      label: t('admin.realms.field.issuer-host-permanent'),
      before: null,
      after: issuerHostOf(draft.issuer),
      direction: 'loosening',
    },
  ];
}

/**
 * The ref of a form that takes the focus to its first field in error: when the form appears with
 * a refusal, and each time `submits` counts another submit. Never as the admin types: an error
 * that goes with a corrected value leaves the focus where it is.
 */
function useFocusOnFault(submits: number) {
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [submits]);
  return form;
}

/** A text field with its label, help and error: the error and the help both describe it. */
function RealmField({
  label,
  help,
  error,
  value,
  onChange,
  maxLength,
  disabled,
  mono = false,
}: {
  readonly label: string;
  readonly help: string;
  readonly error: string | undefined;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly maxLength: number;
  readonly disabled: boolean;
  readonly mono?: boolean;
}) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        maxLength={maxLength}
        disabled={disabled}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        aria-describedby={
          error === undefined ? `${id}-help` : `${id}-error ${id}-help`
        }
        aria-invalid={error === undefined ? undefined : true}
        className={mono ? 'font-mono' : undefined}
      />
      {error === undefined ? null : (
        <p
          id={`${id}-error`}
          data-field-error
          className="text-destructive text-sm wrap-anywhere"
        >
          {error}
        </p>
      )}
      <p id={`${id}-help`} className="text-muted-foreground text-sm">
        {help}
      </p>
    </div>
  );
}

/**
 * The form of a new realm, or of a live realm's sandbox: its name and its issuer. Above the
 * fields it says what the admin cannot take back or must do themselves: the issuer host is
 * permanent, and its DNS and TLS are theirs to set up (ADR-019 Decision 1).
 */
export function RealmForm({
  heading,
  body,
  initial,
  problems: refused,
  notice,
  locked,
  onReview,
}: {
  readonly heading: string;
  readonly body: string;
  readonly initial: RealmDraft;
  /** What the admin API refused of the draft, on its fields. */
  readonly problems: RealmProblems;
  /** What it refused that is no field's. */
  readonly notice?: string;
  readonly locked: boolean;
  readonly onReview: (draft: RealmDraft) => void;
}) {
  const { t } = useTranslator();
  const faultText = useIssuerFaultText();
  const headingId = useId();
  const [draft, setDraft] = useState<RealmDraft>(initial);
  const [problems, setProblems] = useState<RealmProblems>(refused);
  const [submits, setSubmits] = useState(0);
  const form = useFocusOnFault(submits);
  const set = (field: keyof RealmDraft, value: string) => {
    setDraft((current) => ({ ...current, [field]: value }));
    // An error stands for the value it was found in.
    setProblems(({ [field]: _found, ...others }) => others);
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const typed = { name: draft.name.trim(), issuer: draft.issuer.trim() };
    const fault = issuerFaultOf(typed.issuer);
    const found: RealmProblems = {
      ...(typed.name === '' ? { name: t('admin.realms.name.required') } : {}),
      ...(fault === undefined ? {} : { issuer: faultText(fault) }),
    };
    setProblems(found);
    setSubmits((count) => count + 1);
    if (Object.keys(found).length === 0) onReview(typed);
  };
  return (
    <form
      ref={form}
      aria-labelledby={headingId}
      noValidate
      onSubmit={submit}
      className="flex max-w-2xl flex-col gap-4"
    >
      <Heading level={2} id={headingId}>
        {heading}
      </Heading>
      <Text>{body}</Text>
      <Alert variant="warning" title={t('admin.realms.before.title')}>
        <ul className="flex list-disc flex-col gap-1 ps-5">
          <li>{t('admin.realms.before.permanent')}</li>
          <li>{t('admin.realms.before.dns-tls')}</li>
        </ul>
      </Alert>
      {notice === undefined ? null : <Alert variant="error">{notice}</Alert>}
      <RealmField
        label={t('admin.realms.field.name')}
        help={t('admin.realms.name.help')}
        error={problems.name}
        value={draft.name}
        onChange={(value) => set('name', value)}
        maxLength={MAX_NAME_LENGTH}
        disabled={locked}
      />
      <RealmField
        label={t('admin.realms.field.issuer')}
        help={t('admin.realms.issuer.help')}
        error={problems.issuer}
        value={draft.issuer}
        onChange={(value) => set('issuer', value)}
        maxLength={MAX_ISSUER_LENGTH}
        disabled={locked}
        mono
      />
      <div>
        <Button type="submit" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
      </div>
    </form>
  );
}

/**
 * The form that adds an endpoint host. The admin API reads the host (a wildcard, a host a realm
 * has already), and its refusal comes back as `problem`, on the field.
 */
export function HostForm({
  initial,
  problem,
  locked,
  onReview,
}: {
  readonly initial: string;
  readonly problem: string | undefined;
  readonly locked: boolean;
  readonly onReview: (host: string) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const [host, setHost] = useState(initial);
  const [error, setError] = useState(problem);
  const [submits, setSubmits] = useState(0);
  const form = useFocusOnFault(submits);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const typed = host.trim();
    if (typed === '') {
      setError(t('admin.realms.host.required'));
      setSubmits((count) => count + 1);
      return;
    }
    setError(undefined);
    onReview(typed);
  };
  return (
    <form
      ref={form}
      aria-labelledby={headingId}
      noValidate
      onSubmit={submit}
      className="flex max-w-2xl flex-col gap-4"
    >
      <Heading level={3} id={headingId}>
        {t('admin.realms.host.add')}
      </Heading>
      <RealmField
        label={t('admin.realms.field.endpoint-host')}
        help={t('admin.realms.host.help')}
        error={error}
        value={host}
        onChange={(value) => {
          setHost(value);
          setError(undefined);
        }}
        maxLength={MAX_HOST_LENGTH}
        disabled={locked}
        mono
      />
      <div>
        <Button type="submit" variant="outline" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
      </div>
    </form>
  );
}

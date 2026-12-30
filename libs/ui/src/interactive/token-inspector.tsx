import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { Label, TextArea, TextField } from 'react-aria-components';

import { useTranslator } from '../i18n/context';
import { Alert } from '../primitives/alert';
import { Button } from '../primitives/button';
import { Heading } from '../primitives/heading';
import { type KeyValueItem, KeyValueList } from '../primitives/key-value-list';
import { Text } from '../primitives/text';

/**
 * What the token inspector shows of a token the realm issued: the admin and developer APIs'
 * inspection, which the app passes as it came. Unknown token types and key states are shown as
 * they are named.
 */
export interface TokenInspection {
  /** `access_token`, `id_token`, `logout_token`, `id_jag` or `unknown`. */
  readonly tokenType: string;
  readonly key: {
    readonly kid: string;
    readonly algorithm: string;
    readonly purpose: string;
    /** `active`, `next`, `retired` or `compromised`. */
    readonly state: string;
  };
  readonly subject: string | null;
  readonly client_id: string | null;
  readonly audience: readonly string[];
  readonly scopes: readonly string[];
  readonly jti: string | null;
  readonly sid: string | null;
  /** RFC 3339. */
  readonly issuedAt: string | null;
  readonly expiresAt: string | null;
  readonly expired: boolean;
  readonly revocation: {
    readonly token: boolean | null;
    readonly session: boolean | null;
    readonly key: boolean;
  };
}

/** The answer of one inspection, as the app hands it back. */
export type TokenInspectorAnswer =
  | { readonly kind: 'inspected'; readonly inspection: TokenInspection }
  /** The realm did not issue it, or, for a developer, not to one of their clients. Nothing more. */
  | { readonly kind: 'not-issued' }
  /** Too many inspections: try again later. */
  | { readonly kind: 'limited' }
  /** The inspection could not be made. */
  | { readonly kind: 'failed' };

export interface TokenInspectorProps {
  /**
   * Inspects `token`. The component forgets the token when the call starts: the field is
   * emptied, and the token is never shown again, stored or put in a URL.
   */
  inspect: (token: string) => Promise<TokenInspectorAnswer>;
  /** What the not-issued answer says; the realm's wording by default. */
  notIssuedMessage?: string;
  /**
   * The Authority Tree's slot (#723): its beta shows where an agent's token sits in its tree. Given
   * the inspection, it renders below the token's details; nothing renders while it is absent.
   */
  renderAuthorityTree?: (inspection: TokenInspection) => ReactNode;
  /**
   * The answer it shows first: a page that inspected the token on the server, without
   * JavaScript, renders it with the answer. None by default.
   */
  defaultAnswer?: TokenInspectorAnswer;
  /**
   * Where the form posts without JavaScript, as `token`. It always posts, so a token never lands in
   * a URL; the current page by default.
   */
  action?: string;
  /** Hidden fields the post carries, such as a CSRF token. */
  hiddenFields?: ReactNode;
}

/** The panel's label of a token type, or the type as named. */
function typeLabel(
  t: ReturnType<typeof useTranslator>['t'],
  type: string
): string {
  switch (type) {
    case 'access_token':
      return t('ui.token-inspector.type.access-token');
    case 'id_token':
      return t('ui.token-inspector.type.id-token');
    case 'logout_token':
      return t('ui.token-inspector.type.logout-token');
    case 'id_jag':
      return t('ui.token-inspector.type.id-jag');
    default:
      return type;
  }
}

/** The panel's label of a key state, or the state as named. */
function keyStateLabel(
  t: ReturnType<typeof useTranslator>['t'],
  state: string
): string {
  switch (state) {
    case 'active':
      return t('ui.token-inspector.key-state.active');
    case 'next':
      return t('ui.token-inspector.key-state.next');
    case 'retired':
      return t('ui.token-inspector.key-state.retired');
    case 'compromised':
      return t('ui.token-inspector.key-state.compromised');
    default:
      return state;
  }
}

/** Why the token no longer works, one sentence each; empty while nothing has ended it. */
function endedReasons(
  t: ReturnType<typeof useTranslator>['t'],
  inspection: TokenInspection
): string[] {
  const { revocation } = inspection;
  const reasons: string[] = [];
  if (revocation.token === true)
    reasons.push(t('ui.token-inspector.ended.token'));
  if (revocation.session === true)
    reasons.push(t('ui.token-inspector.ended.session'));
  if (revocation.key) reasons.push(t('ui.token-inspector.ended.key'));
  if (inspection.expired) reasons.push(t('ui.token-inspector.ended.expired'));
  return reasons;
}

/** What the live region says of an inspected token: that it was read, and whether it works. */
function summaryOf(
  t: ReturnType<typeof useTranslator>['t'],
  inspection: TokenInspection
): string {
  const reasons = endedReasons(t, inspection);
  return [
    t('ui.token-inspector.inspected'),
    reasons.length === 0
      ? t('ui.token-inspector.valid')
      : t('ui.token-inspector.ended'),
    ...reasons,
  ].join(' ');
}

/**
 * The details of one inspected token: whether anything ended it, then its type, key, claims and
 * times. A static panel: a page can render it from an inspection without the form.
 *
 * **Role:** a summary `alert`-styled status, then a description list.
 *
 * **States:** valid; expired; token revoked; session revoked; key retired; unknown type or state.
 */
export function TokenInspectionPanel({
  inspection,
  announce = true,
  children,
}: {
  inspection: TokenInspection;
  /**
   * Whether the summary line is a live region (`status` or `alert`), read out when it appears.
   * False when the page announces the answer itself, so it is not read twice. Default true.
   */
  announce?: boolean;
  /** Below the details: the Authority Tree's slot. */
  children?: ReactNode;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const { revocation } = inspection;
  const ended = endedReasons(t, inspection);
  const quiet = announce ? {} : { role: 'none' };

  const yesNo = (value: boolean | null) =>
    value === null
      ? t('ui.token-inspector.not-applicable')
      : value
        ? t('ui.token-inspector.yes')
        : t('ui.token-inspector.no');
  const none = t('ui.token-inspector.none');
  const list = (values: readonly string[]) =>
    values.length === 0 ? none : values.join(' ');

  const items: KeyValueItem[] = [
    {
      key: 'type',
      label: t('ui.token-inspector.field.type'),
      value: typeLabel(t, inspection.tokenType),
    },
    {
      key: 'key',
      label: t('ui.token-inspector.field.key'),
      value: `${inspection.key.kid} (${inspection.key.algorithm})`,
      mono: true,
    },
    {
      key: 'key-state',
      label: t('ui.token-inspector.field.key-state'),
      value: keyStateLabel(t, inspection.key.state),
    },
    {
      key: 'subject',
      label: t('ui.token-inspector.field.subject'),
      value: inspection.subject ?? none,
      mono: true,
    },
    {
      key: 'client',
      label: t('ui.token-inspector.field.client'),
      value: inspection.client_id ?? none,
      mono: true,
    },
    {
      key: 'audience',
      label: t('ui.token-inspector.field.audience'),
      value: list(inspection.audience),
      mono: true,
    },
    {
      key: 'scopes',
      label: t('ui.token-inspector.field.scopes'),
      value: list(inspection.scopes),
      mono: true,
    },
    {
      key: 'jti',
      label: t('ui.token-inspector.field.jti'),
      value: inspection.jti ?? none,
      mono: true,
    },
    {
      key: 'sid',
      label: t('ui.token-inspector.field.sid'),
      value: inspection.sid ?? none,
      mono: true,
    },
    {
      key: 'issued',
      label: t('ui.token-inspector.field.issued'),
      value: inspection.issuedAt ?? none,
      mono: true,
    },
    {
      key: 'expires',
      label: t('ui.token-inspector.field.expires'),
      value: inspection.expiresAt ?? none,
      mono: true,
    },
    {
      key: 'token-revoked',
      label: t('ui.token-inspector.field.token-revoked'),
      value: yesNo(revocation.token),
    },
    {
      key: 'session-revoked',
      label: t('ui.token-inspector.field.session-revoked'),
      value: yesNo(revocation.session),
    },
    {
      key: 'key-retired',
      label: t('ui.token-inspector.field.key-retired'),
      value: yesNo(revocation.key),
    },
  ];

  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading id={headingId} level={2}>
        {t('ui.token-inspector.result')}
      </Heading>
      {ended.length === 0 ? (
        <Alert
          variant="success"
          title={t('ui.token-inspector.valid')}
          {...quiet}
        />
      ) : (
        <Alert
          variant="warning"
          title={t('ui.token-inspector.ended')}
          {...quiet}
        >
          <p>{ended.join(' ')}</p>
        </Alert>
      )}
      <KeyValueList items={items} aria-labelledby={headingId} />
      {children}
    </section>
  );
}

/**
 * The token inspector (ADR-020 §5 criterion 3): a paste box and a result panel. The pasted token
 * is sent once and forgotten: the field empties as the inspection starts, and the panel shows
 * what the realm says of it, never the token. A token another realm issued gets one answer, with
 * nothing of what it claims.
 *
 * **Role:** a `form` with a labelled multi-line text field and a submit button; the answer is
 * announced in a polite `status` region.
 *
 * **Keyboard:** Tab reaches the field and the button; Enter in the field adds a line, the button
 * inspects.
 *
 * **States:** empty; inspecting (the button is disabled); inspected; not issued by this realm; too
 * many inspections; failed.
 */
export function TokenInspector({
  inspect,
  notIssuedMessage,
  renderAuthorityTree,
  defaultAnswer,
  action,
  hiddenFields,
}: TokenInspectorProps) {
  const { t } = useTranslator();
  const [value, setValue] = useState('');
  const [pending, setPending] = useState(false);
  const [answer, setAnswer] = useState<TokenInspectorAnswer | undefined>(
    defaultAnswer
  );

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const token = value.trim();
    if (token.length === 0 || pending) return;
    // Forget the token at once: it is never shown again.
    setValue('');
    setPending(true);
    setAnswer(undefined);
    try {
      setAnswer(await inspect(token));
    } catch {
      setAnswer({ kind: 'failed' });
    } finally {
      setPending(false);
    }
  }

  const status = pending
    ? t('ui.token-inspector.inspecting')
    : answer === undefined
      ? ''
      : answer.kind === 'inspected'
        ? summaryOf(t, answer.inspection)
        : answer.kind === 'not-issued'
          ? (notIssuedMessage ?? t('ui.token-inspector.not-issued'))
          : answer.kind === 'limited'
            ? t('ui.token-inspector.limited')
            : t('ui.token-inspector.failed');

  return (
    <div className="flex flex-col gap-6">
      <form
        method="post"
        action={action}
        onSubmit={onSubmit}
        className="flex flex-col gap-3"
        autoComplete="off"
      >
        {hiddenFields}
        <TextField
          value={value}
          onChange={setValue}
          isRequired
          className="flex flex-col gap-1.5"
        >
          <Label className="text-foreground text-sm font-medium">
            {t('ui.token-inspector.field')}
          </Label>
          <TextArea
            name="token"
            rows={5}
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="off"
            className="rounded-control border-input text-foreground focus-visible:border-ring w-full border bg-transparent px-3 py-2 font-mono text-sm break-all"
          />
          <Text size="sm" className="text-muted-foreground">
            {t('ui.token-inspector.help')}
          </Text>
        </TextField>
        <div>
          <Button type="submit" disabled={pending}>
            {t('ui.token-inspector.submit')}
          </Button>
        </div>
      </form>
      <div role="status" aria-live="polite" className="sr-only">
        {status}
      </div>
      {answer?.kind === 'inspected' ? (
        <TokenInspectionPanel inspection={answer.inspection} announce={false}>
          {renderAuthorityTree?.(answer.inspection)}
        </TokenInspectionPanel>
      ) : answer !== undefined ? (
        <Alert
          variant={answer.kind === 'not-issued' ? 'info' : 'error'}
          role="none"
        >
          <p>{status}</p>
        </Alert>
      ) : null}
    </div>
  );
}

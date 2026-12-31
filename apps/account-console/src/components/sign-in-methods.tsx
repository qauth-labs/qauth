import {
  Alert,
  Button,
  Heading,
  Input,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import {
  type FormEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useSyncExternalStore,
} from 'react';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  useAccountAction,
  useResumedRefusal,
} from './account-action';
import { ACCOUNT_DELETION_PATH } from './account-deletion-data';
import { AUTHENTICATOR_APP_PATH } from './authenticator-app-data';
import { headTranslator, pageTitle, sectionName } from './console-shell';
import { RECOVERY_CODES_PATH } from './recovery-codes-data';
import { sectionIntro } from './section';
import {
  PASSWORD_CHANGE_ACTION,
  PASSWORD_MAX_CHARACTERS,
  type SignInMethods,
} from './sign-in-methods-data';

/**
 * THE SIGN-IN AND SECURITY SECTION (#685, ACC-04; ADR-020 §3, ADR-017
 * Decision 8): every way the person signs in, each with its status and an
 * action, and the password change.
 *
 * - The password, while the account has one: when it was last changed, and
 *   the change, with the current password and a new one. The realm's length
 *   rule stands under the new password before anything is sent; a refusal
 *   names its reasons there (the policy's and the breach list's), and a wrong
 *   current password says so under that field, whether the page's own post
 *   or the shell's resume after a new sign-in read it. Saving it signs the
 *   person out on other browsers and devices, and stops the apps' renewals,
 *   which the form says first. A passkey-only account has no password block:
 *   setting a first password is no change of this section.
 * - Passkeys, the authenticator app and the recovery codes, each linking to
 *   its own page: the passkeys' lists and changes them (#686), the others
 *   set up or remove the app and make new codes (#687). With no passkey, the
 *   passkeys' entry, where the realm offers them, suggests adding one.
 * - The linked sign-ins, accounts at other providers and wallets, linking to
 *   the page that lists, links and removes them (#1507): shown while the
 *   account has one or the realm offers one to link. Wallets count only
 *   while the realm offers wallet sign-in.
 * - The way to the account's deletion (#692), last: its own page says what goes
 *   and whether the person can delete the account (`account-deletion.tsx`).
 *
 * The change runs on the console's server (`server/sign-in-methods.ts`):
 * the page posts the two passwords once and keeps neither. The console's
 * server keeps them only while a recent sign-in the account API asks for is
 * on its way (`server/account-actions.ts`: ten minutes at most, cleared
 * within a minute after), and never past the change.
 */

/** A method's own page, under the section. */
export type MethodPageId =
  | 'passkeys'
  | 'authenticator-app'
  | 'recovery-codes'
  | 'linked-sign-ins';

/** Where each method's own page is. */
export const METHOD_PATHS: Readonly<Record<MethodPageId, string>> = {
  passkeys: '/security/passkeys',
  'authenticator-app': AUTHENTICATOR_APP_PATH,
  'recovery-codes': RECOVERY_CODES_PATH,
  'linked-sign-ins': '/security/linked-sign-ins',
};

/** The id of the password change's block, which the password's entry links to. */
export const PASSWORD_CHANGE_ID = 'change-password';

/** A method's name: its entry's heading, and its own page's. */
export function methodName(
  t: Translator['t'],
  method: MethodPageId | 'password'
): string {
  switch (method) {
    case 'password':
      return t('account.security.password.name');
    case 'passkeys':
      return t('account.security.passkeys.name');
    case 'authenticator-app':
      return t('account.security.totp.name');
    case 'recovery-codes':
      return t('account.security.recovery-codes.name');
    case 'linked-sign-ins':
      return t('account.security.linked-sign-ins.name');
  }
}

/** A method page's `head`: the method's name, then the console's. */
export function methodHead(method: MethodPageId) {
  return ({
    matches,
  }: {
    matches: readonly { routeId: string; loaderData?: unknown }[];
  }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, methodName(translator.t, method)) },
      ],
    };
  };
}

/** The line under a method's own page's heading. */
function methodIntro(t: Translator['t'], method: MethodPageId): string {
  switch (method) {
    case 'passkeys':
      return t('account.security.passkeys.intro');
    case 'authenticator-app':
      return t('account.security.totp.intro');
    case 'recovery-codes':
      return t('account.security.recovery-codes.intro');
    case 'linked-sign-ins':
      return t('account.security.linked-sign-ins.intro');
  }
}

/**
 * Whether the page has hydrated: `false` in the server's render and the
 * first one in the browser, which must match it, `true` after.
 */
export function useHydrated(): boolean {
  return useSyncExternalStore(noSubscription, onTheClient, onTheServer);
}

/** Nothing to subscribe to: whether the page runs in a browser never changes. */
const noSubscription = () => () => undefined;
const onTheClient = () => true;
const onTheServer = () => false;

/**
 * When the password was last changed: a date in the reader's own time zone
 * once the page runs in their browser, in UTC in the server's render (which
 * knows no reader's zone), so the two renders agree when the page hydrates.
 */
function ChangedOn({ at }: { readonly at: string }) {
  const { t, formatDate } = useTranslator();
  const hydrated = useHydrated();
  const shown = formatDate(new Date(at), {
    dateStyle: 'long',
    ...(hydrated ? {} : { timeZone: 'UTC' }),
  });
  return (
    <time dateTime={at}>
      {t('account.security.password.status.changed', { time: shown })}
    </time>
  );
}

/** One way of signing in: its name, its status, and what the person can do. */
function MethodEntry({
  method,
  status,
  children,
  empty = false,
}: {
  readonly method: MethodPageId | 'password';
  readonly status: ReactNode;
  readonly children?: ReactNode;
  /** Whether it is the empty state that suggests adding a passkey. */
  readonly empty?: boolean;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <li
      aria-labelledby={headingId}
      data-method={method}
      {...(empty ? { 'data-empty-state': method } : {})}
      className="border-border rounded-surface flex flex-col gap-2 border p-4"
    >
      <Heading level={3} id={headingId}>
        {methodName(t, method)}
      </Heading>
      <Text data-method-status="">{status}</Text>
      {children}
    </li>
  );
}

/** Each way the person signs in, with its status and its action. */
function MethodList({ methods }: { readonly methods: SignInMethods }) {
  const { t } = useTranslator();
  const headingId = useId();
  const { password, passkeys, totp, recoveryCodes, linkedAccounts, wallets } =
    methods;
  const suggestPasskey = passkeys.count === 0 && passkeys.available;
  // A recovery code stands in for a lost passkey or authenticator app: the
  // codes come with the first of those, and mean nothing before.
  const showCodes =
    passkeys.count > 0 || totp.enabled || recoveryCodes.remaining > 0;
  const linked = linkedAccounts.count - (wallets.available ? 0 : wallets.count);
  const showLinked =
    linked > 0 || linkedAccounts.providers.length > 0 || wallets.available;
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading level={2} id={headingId}>
        {t('account.security.methods.heading')}
      </Heading>
      <ul className="flex flex-col gap-3">
        {password.set ? (
          <MethodEntry
            method="password"
            status={
              password.changedAt === null ? (
                t('account.security.password.status.set')
              ) : (
                <ChangedOn at={password.changedAt} />
              )
            }
          >
            <Link href={`#${PASSWORD_CHANGE_ID}`}>
              {t('account.security.password.action')}
            </Link>
          </MethodEntry>
        ) : null}
        {suggestPasskey ? (
          <MethodEntry
            method="passkeys"
            status={t('account.security.passkeys.empty')}
            empty
          >
            <Text size="sm" tone="muted">
              {t('account.security.passkeys.suggestion')}
            </Text>
            <Link href={METHOD_PATHS.passkeys}>
              {t('account.security.passkeys.add')}
            </Link>
          </MethodEntry>
        ) : passkeys.count > 0 ? (
          <MethodEntry
            method="passkeys"
            status={t('account.security.passkeys.status', {
              count: passkeys.count,
            })}
          >
            <Link href={METHOD_PATHS.passkeys}>
              {t('account.security.passkeys.manage')}
            </Link>
          </MethodEntry>
        ) : null}
        <MethodEntry
          method="authenticator-app"
          status={
            totp.enabled
              ? t('account.security.totp.on')
              : t('account.security.totp.off')
          }
        >
          <Link href={METHOD_PATHS['authenticator-app']}>
            {totp.enabled
              ? t('account.security.totp.manage')
              : t('account.security.totp.set-up')}
          </Link>
        </MethodEntry>
        {showCodes ? (
          <MethodEntry
            method="recovery-codes"
            status={t('account.security.recovery-codes.status', {
              count: recoveryCodes.remaining,
            })}
          >
            <Link href={METHOD_PATHS['recovery-codes']}>
              {t('account.security.recovery-codes.manage')}
            </Link>
          </MethodEntry>
        ) : null}
        {showLinked ? (
          <MethodEntry
            method="linked-sign-ins"
            status={t('account.security.linked-sign-ins.status', {
              count: linked,
            })}
          >
            <Link href={METHOD_PATHS['linked-sign-ins']}>
              {linked > 0
                ? t('account.security.linked-sign-ins.manage')
                : t('account.security.linked-sign-ins.add')}
            </Link>
          </MethodEntry>
        ) : null}
      </ul>
    </section>
  );
}

/**
 * One reason the account API gave for refusing a new password, in words; a
 * reason this console does not know is not listed.
 */
export function passwordReasonText(
  t: Translator['t'],
  reason: string,
  rule: Pick<SignInMethods['password'], 'minLength' | 'maxLength'>
): string | null {
  switch (reason) {
    case 'too_short':
      return t('account.security.password.reason.too-short', {
        min: rule.minLength,
      });
    case 'too_long':
      return t('account.security.password.reason.too-long', {
        max: rule.maxLength,
      });
    case 'blocklisted':
      return t('account.security.password.reason.blocklisted');
    case 'too_weak':
      return t('account.security.password.reason.too-weak');
    case 'breached':
      return t('account.security.password.reason.breached');
    default:
      return null;
  }
}

/** What a finished change says, and where: under a field, or above the button. */
type ChangeOutcome =
  | { readonly at: 'current' }
  | { readonly at: 'new'; readonly reasons: readonly string[] }
  | { readonly at: 'form'; readonly result: ActionResult }
  | { readonly at: 'throttled' };

/** Where a finished change's result is said. */
function outcomeOf(result: ActionResult): ChangeOutcome {
  if (result.kind === 'refused') {
    if (result.code === 'invalid_current_password') return { at: 'current' };
    if (result.code === 'weak_password')
      return { at: 'new', reasons: result.reasons ?? [] };
    if (result.code === 'too_many_requests') return { at: 'throttled' };
  }
  return { at: 'form', result };
}

/** The text of a form's field; empty for a field it lacks or one that holds a file. */
function textOf(form: FormData, name: string): string {
  const value = form.get(name);
  return typeof value === 'string' ? value : '';
}

/**
 * The password change: the current password and a new one, posted as the
 * `password.change` action. `preview` shows a refusal's state with nothing
 * sent, for the checks' build alone (`?state=password-refused`).
 */
function PasswordChange({
  csrf,
  rule,
  preview,
}: {
  readonly csrf: string;
  readonly rule: Pick<SignInMethods['password'], 'minLength' | 'maxLength'>;
  readonly preview?: ActionResult;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  // A change that waited for a new sign-in is finished by the shell's resume:
  // its refusal is this form's to say, as one of the page's own post.
  const resumed = useResumedRefusal(PASSWORD_CHANGE_ACTION);
  const currentRef = useRef<HTMLInputElement>(null);
  const nextRef = useRef<HTMLInputElement>(null);
  const answered =
    state.kind === 'finished'
      ? state.result
      : state.kind === 'idle'
        ? resumed
        : undefined;
  const finished = answered ?? preview;
  const outcome = finished === undefined ? undefined : outcomeOf(finished);

  // After a refusal, focus goes to the field it is about, once.
  useEffect(() => {
    if (answered === undefined) return;
    const at = outcomeOf(answered).at;
    if (at === 'current') currentRef.current?.focus();
    if (at === 'new') nextRef.current?.focus();
  }, [answered]);

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void run(PASSWORD_CHANGE_ACTION, {
      currentPassword: textOf(form, 'currentPassword'),
      newPassword: textOf(form, 'newPassword'),
    });
  };

  const reasons =
    outcome?.at === 'new'
      ? outcome.reasons.flatMap((reason) => {
          const text = passwordReasonText(t, reason, rule);
          return text === null ? [] : [{ reason, text }];
        })
      : [];
  const running = state.kind === 'running';
  return (
    <section
      id={PASSWORD_CHANGE_ID}
      aria-labelledby={`${PASSWORD_CHANGE_ID}-heading`}
      data-password-change=""
      className="flex flex-col gap-3"
    >
      <Heading level={2} id={`${PASSWORD_CHANGE_ID}-heading`}>
        {t('account.security.password.heading')}
      </Heading>
      <Text tone="muted">{t('account.security.password.lead')}</Text>
      {/*
        Posted by script, as JSON: without it the form posts to the action
        route, which takes JSON alone, so a password never lands in a URL.
      */}
      <form
        method="post"
        action="/actions/account"
        onSubmit={onSubmit}
        className="flex flex-col gap-4"
      >
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="current-password">
            {t('account.security.password.current')}
          </Label>
          <Input
            ref={currentRef}
            id="current-password"
            name="currentPassword"
            type="password"
            autoComplete="current-password"
            required
            maxLength={PASSWORD_MAX_CHARACTERS}
            {...(outcome?.at === 'current'
              ? {
                  'aria-invalid': true,
                  'aria-describedby': 'current-password-error',
                }
              : {})}
          />
          {outcome?.at === 'current' ? (
            <Text
              id="current-password-error"
              size="sm"
              className="text-destructive"
            >
              {t('account.security.password.wrong-current')}
            </Text>
          ) : null}
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="new-password">
            {t('account.security.password.new')}
          </Label>
          <Input
            ref={nextRef}
            id="new-password"
            name="newPassword"
            type="password"
            autoComplete="new-password"
            required
            maxLength={PASSWORD_MAX_CHARACTERS}
            aria-describedby={
              outcome?.at === 'new'
                ? 'new-password-rule new-password-error'
                : 'new-password-rule'
            }
            {...(outcome?.at === 'new' ? { 'aria-invalid': true } : {})}
          />
          <Text id="new-password-rule" size="sm" tone="muted">
            {t('account.security.password.rule', {
              min: rule.minLength,
              max: rule.maxLength,
            })}
          </Text>
          {outcome?.at === 'new' ? (
            <div id="new-password-error" data-password-refused="">
              <Alert
                variant="error"
                title={t('account.security.password.refused')}
              >
                {reasons.length === 0 ? null : (
                  <ul className="list-disc ps-5">
                    {reasons.map(({ reason, text }) => (
                      <li key={reason} data-reason={reason}>
                        {text}
                      </li>
                    ))}
                  </ul>
                )}
              </Alert>
            </div>
          ) : null}
        </div>
        {outcome?.at === 'throttled' ? (
          <Alert variant="error">
            {t('account.security.password.throttled')}
          </Alert>
        ) : outcome?.at === 'form' ? (
          <ActionOutcome result={outcome.result} />
        ) : null}
        {running ? (
          <Text role="status" size="sm" tone="muted">
            {t('account.action.working')}
          </Text>
        ) : null}
        <div>
          <Button type="submit" disabled={running}>
            {t('account.security.password.submit')}
          </Button>
        </div>
      </form>
    </section>
  );
}

/** The way to the account deletion page, which says what goes and deletes the account. */
function DeleteAccountEntry() {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-delete-account=""
    >
      <Heading level={2} id={headingId}>
        {t('account.deletion.entry.heading')}
      </Heading>
      <Text>{t('account.deletion.entry.lead')}</Text>
      <Link href={ACCOUNT_DELETION_PATH} className="self-start">
        {t('account.deletion.entry.link')}
      </Link>
    </section>
  );
}

/**
 * The section's page, `/security`: its heading and line, each way of signing
 * in, and the password change while the account has a password.
 */
export function SecurityPage({
  methods,
  csrf,
  preview,
}: {
  readonly methods: SignInMethods;
  readonly csrf: string;
  /** A refusal the checks' build shows by `?state=password-refused`; nothing in any other. */
  readonly preview?: ActionResult;
}) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6" data-section="security">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{sectionName(t, 'security')}</Heading>
        <Text>{sectionIntro(t, 'security')}</Text>
      </div>
      <MethodList methods={methods} />
      {methods.password.set ? (
        <PasswordChange
          csrf={csrf}
          rule={methods.password}
          {...(preview === undefined ? {} : { preview })}
        />
      ) : null}
      <DeleteAccountEntry />
    </div>
  );
}

/**
 * A method's own page (`/security/passkeys`, `/security/authenticator-app`,
 * `/security/recovery-codes`, `/security/linked-sign-ins`): its heading, its
 * line, the way back to the section, and its body: the passkeys' list (#686),
 * the app's set-up or removal, the codes left and a new set (#687), or the
 * linked accounts and wallets (#1507).
 */
export function MethodPage({
  method,
  children,
}: {
  readonly method: MethodPageId;
  readonly children: ReactNode;
}) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-4" data-method-page={method}>
      <Link href="/security" className="self-start text-sm">
        {t('account.security.back')}
      </Link>
      <Heading level={1}>{methodName(t, method)}</Heading>
      <Text>{methodIntro(t, method)}</Text>
      {children}
    </div>
  );
}

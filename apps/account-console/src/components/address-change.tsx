import {
  Alert,
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  useAccountAction,
  useResumedResult,
} from './account-action';
import {
  ADDRESS_CHANGE_CONFIRM_ACTION,
  ADDRESS_CHANGE_START_ACTION,
  ADDRESS_CODE_DIGITS,
  ADDRESS_CODE_MINUTES,
  ADDRESS_MAX_LENGTH,
  addressChangeStartedOf,
  addressCodeOf,
  addressesOf,
  addressUseOf,
  changeBlocked,
  type ConsoleAddresses,
  emailAddressOf,
} from './addresses-data';
import { useHydrated } from './sign-in-methods';

/**
 * THE ADDRESS PAGE (#690; ADR-020 §3, ADR-017 Decision 5, ADR-002):
 * `/profile/address`, which changes the address the account signs in with,
 * or adds or changes the contact address of an account that signs in
 * without one, such as a passkey-only account.
 *
 * - The current address stays shown as the current one until the change is
 *   complete: a started change changes nothing.
 * - The form takes the new address and needs JavaScript: it starts the
 *   change on the console's server, and the account API mails an 8-digit
 *   code to the new address. What the page says next is the same whether or
 *   not the address belongs to another account: the account API answers
 *   alike, and the page never hints which it was.
 * - The code step says where the code went, takes the code, and offers to
 *   start again with another address. A wrong code is said under the field,
 *   and the step stays; a change that lapsed or ended, an address another
 *   account took meanwhile, and a realm that stopped allowing the change are
 *   said with a way to start again where one helps.
 * - Once done, a new sign-in address says the old one was told and the other
 *   sessions were signed out (the console renews its own sign-in first:
 *   `server/addresses.ts`); a contact address says it is the contact address now.
 * - A realm that lets only an admin change a sign-in address shows no form.
 * - Both steps ask for a recent sign-in with the account's strongest factor,
 *   which the account API asks for itself: either goes to the sign-in and
 *   comes back to finish (`components/account-action.tsx`), the code kept on
 *   the console's server while the sign-in is on its way, as it works ten
 *   minutes.
 *
 * The new address and the code live in the page's memory alone, never in
 * its address or its server-rendered HTML; both forms post as JSON, by
 * script, so neither lands in a URL.
 */

/** Something the page says about its form or its code, under the field or beside it. */
type Problem =
  /** What was typed is no address, or no code of eight digits: nothing was sent. */
  | { readonly kind: 'malformed' }
  | { readonly kind: 'result'; readonly result: ActionResult };

/** Where a change stands on the page. */
export type AddressStep =
  | { readonly at: 'form'; readonly problem?: Problem }
  | {
      readonly at: 'code';
      /** The new address; unknown on a page a new sign-in came back to. */
      readonly address?: string;
      readonly problem?: Problem;
    }
  | {
      readonly at: 'done';
      /** The addresses after the change. */
      readonly addresses: ConsoleAddresses;
      /** The addresses before it, as the page loaded them. */
      readonly before: ConsoleAddresses;
    };

/** What the checks' build shows by `?state=`, with nothing sent; nothing in any other build. */
export interface AddressChangeView {
  readonly step: AddressStep;
}

/** The code of a refusal the page reads, if it is one. */
const codeOf = (problem: Problem | undefined): string | undefined =>
  problem?.kind === 'result' && problem.result.kind === 'refused'
    ? problem.result.code
    : undefined;

/** Whether a refusal says the realm lets only an admin change the address. */
const blockedBy = (problem: Problem | undefined) =>
  codeOf(problem) === 'disabled_by_realm';

/** Whether a code step's refusal asks for a new start: the change lapsed or ended, or the address was taken. */
const restartsOn = (problem: Problem | undefined) => {
  const code = codeOf(problem);
  return code === 'not_found' || code === 'conflict';
};

/** The current address, as the page names it: the one the account signs in with, or its contact address. */
function CurrentAddress({
  addresses,
}: {
  readonly addresses: ConsoleAddresses;
}) {
  const { t } = useTranslator();
  const signIn = addressUseOf(addresses) === 'sign_in';
  const address = signIn ? addresses.signInAddress : addresses.contactAddress;
  return (
    <KeyValueList
      items={[
        {
          key: 'current',
          label: signIn
            ? t('account.address.current.sign-in')
            : t('account.address.current.contact'),
          value: (
            <span data-current-address="">
              {address ?? t('account.address.current.none')}
            </span>
          ),
        },
      ]}
    />
  );
}

/**
 * The form for the new address: the `addressChange.start` action. A start
 * the account API asks a new sign-in for leaves the page, and the shell's
 * resume finishes it.
 */
function AddressForm({
  addresses,
  csrf,
  problem: shown,
  focus,
  onStarted,
  onBlocked,
}: {
  readonly addresses: ConsoleAddresses;
  readonly csrf: string;
  readonly problem?: Problem;
  /** Whether the field takes the focus as the form shows: it was asked for again. */
  readonly focus: boolean;
  readonly onStarted: (address: string) => void;
  readonly onBlocked: () => void;
}) {
  const { t } = useTranslator();
  const hydrated = useHydrated();
  const { state, run } = useAccountAction(csrf);
  const [malformed, setMalformed] = useState(false);
  const fieldRef = useRef<HTMLInputElement>(null);
  const headingId = useId();
  const result = state.kind === 'finished' ? state.result : undefined;
  const pending = state.kind === 'running' || result?.kind === 'signInAgain';
  const problem: Problem | undefined = malformed
    ? { kind: 'malformed' }
    : result === undefined
      ? shown
      : result.kind === 'done'
        ? undefined
        : { kind: 'result', result };
  const code = codeOf(problem);

  useEffect(() => {
    if (focus) fieldRef.current?.focus();
  }, [focus]);

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const address = emailAddressOf(
      new FormData(event.currentTarget).get('address')
    );
    if (address === undefined) {
      setMalformed(true);
      fieldRef.current?.focus();
      return;
    }
    setMalformed(false);
    void run(ADDRESS_CHANGE_START_ACTION, { address }).then((answer) => {
      if (answer.kind === 'done') {
        const started = addressChangeStartedOf(answer.data);
        if (started !== undefined) onStarted(started.address);
        return;
      }
      if (answer.kind === 'refused' && answer.code === 'disabled_by_realm') {
        onBlocked();
        return;
      }
      if (answer.kind === 'refused') fieldRef.current?.focus();
    });
  };

  const fieldError =
    problem?.kind === 'malformed'
      ? t('account.address.form.invalid')
      : code === 'conflict'
        ? t('account.address.form.same')
        : code === 'validation_error' || code === 'bad_request'
          ? t('account.address.form.refused')
          : undefined;
  const use = addressUseOf(addresses);
  const heading =
    use === 'sign_in'
      ? t('account.address.form.heading.sign-in')
      : addresses.contactAddress === null
        ? t('account.address.form.heading.add')
        : t('account.address.form.heading.contact');
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-address-form=""
    >
      <Heading level={2} id={headingId}>
        {heading}
      </Heading>
      <noscript>
        <p>{t('account.address.form.needs-script')}</p>
      </noscript>
      {/*
        Posted by script, as JSON: without it the form posts to the action
        route, which takes JSON alone, so the address never lands in a URL.
      */}
      <form
        method="post"
        action="/actions/account"
        onSubmit={onSubmit}
        noValidate
        className="flex flex-col gap-1.5"
      >
        <Label htmlFor="new-address">{t('account.address.form.label')}</Label>
        <Input
          ref={fieldRef}
          id="new-address"
          name="address"
          type="email"
          autoComplete="email"
          spellCheck={false}
          required
          maxLength={ADDRESS_MAX_LENGTH}
          readOnly={pending}
          aria-describedby={
            fieldError === undefined
              ? 'new-address-hint'
              : 'new-address-hint new-address-error'
          }
          {...(fieldError === undefined ? {} : { 'aria-invalid': true })}
        />
        <Text id="new-address-hint" size="sm" tone="muted">
          {t('account.address.form.hint', { digits: ADDRESS_CODE_DIGITS })}
        </Text>
        {fieldError === undefined ? null : (
          <Text id="new-address-error" size="sm" className="text-destructive">
            {fieldError}
          </Text>
        )}
        {code === 'too_many_requests' ? (
          <div className="mt-2">
            <Alert variant="error">{t('account.address.throttled')}</Alert>
          </div>
        ) : problem?.kind === 'result' &&
          fieldError === undefined &&
          !blockedBy(problem) ? (
          <div className="mt-2">
            <ActionOutcome result={problem.result} />
          </div>
        ) : null}
        <div className="mt-2">
          <Button type="submit" disabled={!hydrated} loading={pending}>
            {t('account.address.form.submit')}
          </Button>
        </div>
      </form>
    </section>
  );
}

/**
 * The code step: where the code went, the code's field, and the way to
 * start again with another address. The `addressChange.confirm` action; a
 * confirmation that waits for a new sign-in leaves the page, and the shell's
 * resume finishes it.
 */
function CodeStep({
  address,
  csrf,
  problem: shown,
  onConfirmed,
  onRestart,
}: {
  readonly address?: string;
  readonly csrf: string;
  readonly problem?: Problem;
  readonly onConfirmed: (addresses: ConsoleAddresses) => void;
  readonly onRestart: () => void;
}) {
  const { t } = useTranslator();
  const hydrated = useHydrated();
  const { state, run } = useAccountAction(csrf);
  const [malformed, setMalformed] = useState(false);
  const fieldRef = useRef<HTMLInputElement>(null);
  const restartRef = useRef<HTMLButtonElement>(null);
  const headingId = useId();
  /** What takes the focus once an answer is said: the field, emptied after a wrong code, or Start again. */
  const focusAfter = useRef<'code' | 'field' | 'restart' | undefined>(
    undefined
  );
  const result = state.kind === 'finished' ? state.result : undefined;
  const pending =
    state.kind === 'running' ||
    result?.kind === 'signInAgain' ||
    result?.kind === 'renewSignIn';
  const problem: Problem | undefined = malformed
    ? { kind: 'malformed' }
    : result === undefined
      ? shown
      : result.kind === 'done'
        ? undefined
        : { kind: 'result', result };
  const code = codeOf(problem);
  const restart = restartsOn(problem);

  // The field takes the focus as the step opens, so a screen reader reads where the code went.
  useEffect(() => {
    fieldRef.current?.focus();
  }, []);

  useEffect(() => {
    const target = focusAfter.current;
    if (target === undefined || pending) return;
    focusAfter.current = undefined;
    if (target === 'restart') {
      restartRef.current?.focus();
      return;
    }
    const field = fieldRef.current;
    if (field === null) return;
    if (target === 'code') field.value = '';
    field.focus();
  });

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const typed = addressCodeOf(new FormData(event.currentTarget).get('code'));
    if (typed === undefined) {
      setMalformed(true);
      fieldRef.current?.focus();
      return;
    }
    setMalformed(false);
    void run(ADDRESS_CHANGE_CONFIRM_ACTION, { code: typed }).then((answer) => {
      if (answer.kind === 'done') {
        const addresses = addressesOf(answer.data);
        if (addresses !== undefined) onConfirmed(addresses);
        return;
      }
      if (answer.kind !== 'refused') return;
      focusAfter.current =
        answer.code === 'invalid_code'
          ? 'code'
          : answer.code === 'not_found' || answer.code === 'conflict'
            ? 'restart'
            : 'field';
    });
  };

  const fieldError =
    problem?.kind === 'malformed'
      ? t('account.address.code.invalid', { digits: ADDRESS_CODE_DIGITS })
      : code === 'invalid_code'
        ? t('account.address.code.wrong')
        : undefined;
  const message =
    code === 'not_found' ? (
      <Alert variant="warning">
        {t('account.address.code.lapsed', { minutes: ADDRESS_CODE_MINUTES })}
      </Alert>
    ) : code === 'conflict' ? (
      <Alert variant="error">{t('account.address.code.taken')}</Alert>
    ) : code === 'disabled_by_realm' ? (
      <Alert variant="error">{t('account.address.code.blocked')}</Alert>
    ) : code === 'too_many_requests' ? (
      <Alert variant="error">{t('account.address.throttled')}</Alert>
    ) : problem?.kind === 'result' && fieldError === undefined ? (
      <ActionOutcome result={problem.result} />
    ) : null;
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-address-code=""
    >
      <Heading level={2} id={headingId}>
        {t('account.address.code.heading')}
      </Heading>
      <Text id="address-code-sent" data-code-sent-to="">
        {address === undefined
          ? t('account.address.code.sent-unnamed', {
              digits: ADDRESS_CODE_DIGITS,
              minutes: ADDRESS_CODE_MINUTES,
            })
          : t('account.address.code.sent', {
              digits: ADDRESS_CODE_DIGITS,
              address,
              minutes: ADDRESS_CODE_MINUTES,
            })}
      </Text>
      <Text size="sm" tone="muted">
        {t('account.address.code.not-received')}
      </Text>
      <form
        method="post"
        action="/actions/account"
        onSubmit={onSubmit}
        noValidate
        className="flex flex-col gap-1.5"
      >
        <Label htmlFor="address-code">{t('account.address.code.label')}</Label>
        <Input
          ref={fieldRef}
          id="address-code"
          name="code"
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          spellCheck={false}
          required
          readOnly={pending}
          className="max-w-56 font-mono tracking-widest"
          aria-describedby={
            fieldError === undefined
              ? 'address-code-sent address-code-hint'
              : 'address-code-sent address-code-hint address-code-error'
          }
          {...(fieldError === undefined ? {} : { 'aria-invalid': true })}
        />
        <Text id="address-code-hint" size="sm" tone="muted">
          {t('account.address.code.hint', { digits: ADDRESS_CODE_DIGITS })}
        </Text>
        {fieldError === undefined ? null : (
          <Text id="address-code-error" size="sm" className="text-destructive">
            {fieldError}
          </Text>
        )}
        <div className="mt-2 flex flex-wrap gap-3">
          <Button type="submit" disabled={!hydrated} loading={pending}>
            {t('account.address.code.submit')}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={pending}
            onClick={onRestart}
          >
            {t('account.address.code.other')}
          </Button>
        </div>
      </form>
      {message === null ? null : (
        <div className="flex flex-col gap-3">
          {message}
          {restart ? (
            <div>
              <Button
                ref={restartRef}
                type="button"
                variant="outline"
                onClick={onRestart}
              >
                {t('account.address.code.restart')}
              </Button>
            </div>
          ) : null}
        </div>
      )}
    </section>
  );
}

/** What the page says once the change is complete. */
function DoneMessage({
  step,
}: {
  readonly step: Extract<AddressStep, { at: 'done' }>;
}) {
  const { t } = useTranslator();
  const { addresses, before } = step;
  if (addresses.signInAddress !== null) {
    return (
      <Alert variant="success">
        {t('account.address.done.sign-in', {
          address: addresses.signInAddress,
        })}
      </Alert>
    );
  }
  const address = addresses.contactAddress ?? '';
  return (
    <Alert variant="success">
      {before.contactAddress === null
        ? t('account.address.done.contact-added', { address })
        : t('account.address.done.contact-changed', { address })}
    </Alert>
  );
}

/** The step the shell's resume read, once a new sign-in came back to the page. */
function resumedStepOf(
  loaded: ConsoleAddresses,
  start: ReturnType<typeof useResumedResult>,
  confirm: ReturnType<typeof useResumedResult>
): AddressStep | undefined {
  if (confirm?.kind === 'done') {
    const addresses = addressesOf(confirm.data);
    return addresses === undefined
      ? undefined
      : { at: 'done', addresses, before: loaded };
  }
  if (confirm?.kind === 'refused')
    return { at: 'code', problem: { kind: 'result', result: confirm } };
  if (start?.kind === 'done') {
    const started = addressChangeStartedOf(start.data);
    return started === undefined
      ? undefined
      : { at: 'code', address: started.address };
  }
  if (start?.kind === 'refused')
    return { at: 'form', problem: { kind: 'result', result: start } };
  return undefined;
}

/**
 * The address page, `/profile/address`: its way back, its heading, its line,
 * the current address, and the form, the code step or what the change did.
 * `preview` shows a state with nothing sent, for the checks' build alone.
 */
export function AddressChangePage({
  addresses: loaded,
  csrf,
  preview,
}: {
  readonly addresses: ConsoleAddresses;
  readonly csrf: string;
  /** A state the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: AddressChangeView;
}) {
  const { t } = useTranslator();
  const resumedStart = useResumedResult(ADDRESS_CHANGE_START_ACTION);
  const resumedConfirm = useResumedResult(ADDRESS_CHANGE_CONFIRM_ACTION);
  // `undefined` until the page itself moves on: then the resumed answer and the preview no longer count.
  const [stepNow, setStepNow] = useState<AddressStep | undefined>(undefined);
  const [blockedNow, setBlockedNow] = useState(false);
  const [askAgain, setAskAgain] = useState(false);
  const outcomeRef = useRef<HTMLDivElement>(null);
  const step: AddressStep = stepNow ??
    resumedStepOf(loaded, resumedStart, resumedConfirm) ??
    preview?.step ?? { at: 'form' };
  const addresses = step.at === 'done' ? step.addresses : loaded;
  const blocked =
    step.at !== 'done' &&
    (blockedNow ||
      changeBlocked(addresses) ||
      (step.at === 'form' && blockedBy(step.problem)));
  const done = step.at === 'done';

  // Once done, what the page says takes the focus: the form it was said from is gone.
  useEffect(() => {
    if (done) outcomeRef.current?.focus();
  }, [done]);

  const restart = () => {
    setAskAgain(true);
    setStepNow({ at: 'form' });
  };
  const use = addressUseOf(addresses);
  const intro =
    use === 'sign_in'
      ? t('account.address.intro.sign-in')
      : addresses.contactAddress === null
        ? t('account.address.intro.add')
        : t('account.address.intro.contact');
  return (
    <div className="flex flex-col gap-4" data-address-page="">
      <Link href="/profile" className="self-start text-sm">
        {t('account.address.back')}
      </Link>
      <Heading level={1}>{t('account.address.title')}</Heading>
      <Text>{intro}</Text>
      {step.at === 'done' ? (
        <div
          ref={outcomeRef}
          tabIndex={-1}
          data-address-outcome=""
          className="outline-none"
        >
          <DoneMessage step={step} />
        </div>
      ) : null}
      <CurrentAddress addresses={addresses} />
      {done ? null : blocked ? (
        <div data-address-blocked="">
          <Alert variant="info">{t('account.address.blocked')}</Alert>
        </div>
      ) : step.at === 'code' ? (
        <CodeStep
          // A new start opens a new step, with nothing of the last one's.
          key={step.address ?? ''}
          {...(step.address === undefined ? {} : { address: step.address })}
          csrf={csrf}
          {...(step.problem === undefined ? {} : { problem: step.problem })}
          onConfirmed={(after) =>
            setStepNow({ at: 'done', addresses: after, before: loaded })
          }
          onRestart={restart}
        />
      ) : (
        <AddressForm
          addresses={addresses}
          csrf={csrf}
          {...(step.problem === undefined ? {} : { problem: step.problem })}
          focus={askAgain}
          onStarted={(address) => setStepNow({ at: 'code', address })}
          onBlocked={() => setBlockedNow(true)}
        />
      )}
    </div>
  );
}

import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import { PasskeyGetControl } from '../passkey/passkey-control';
import type { ScreenProps } from '../registry';
import { StepError } from '../sign-in/parts';
import { APPROVAL_STEP, approvalParams, approvesOwnChange } from './steps';

/** The shortest wait the expiry line names: a request that ends within the minute says "in 1 minute". */
const MINUTE_MS = 60_000;

/**
 * How long the request has left, as the page's locale says it ("in 5
 * minutes"), counted in whole minutes, rounded up and never under one: the
 * interaction ends with the approval (`expiresAt`), at most five minutes
 * after it was filed. The page's script counts it down from `expiresAt`.
 */
export function expiresIn(
  locale: string,
  expiresAt: string,
  now = Date.now()
): string {
  const left = Date.parse(expiresAt) - now;
  const minutes = Number.isFinite(left)
    ? Math.max(1, Math.ceil(left / MINUTE_MS))
    : 1;
  return new Intl.RelativeTimeFormat(locale, { numeric: 'auto' }).format(
    minutes,
    'minute'
  );
}

/**
 * The approvals an operation needs and holds, as the page's script reads them
 * from the personal data (`approvalsRequired`-`approvalsGiven`): each has its
 * own line, which the script shows. An approval that holds every approval it
 * needs is no longer pending, so no read has one.
 */
const APPROVAL_COUNTS = ['1-0', '2-0', '2-1'] as const;

/**
 * The approval page (#622; ADR-019 Decision 7, ADR-020 §3): an admin's
 * decision on a security operation, the step the approval's `approvalUrl`
 * starts (#617). The approver sees what they approve, and decides with a
 * passkey or declines.
 *
 * What the request is lives only in the step's personal data, which the
 * page's scripts read with the flow cookie (`enhance/sign-in.js`), and which
 * the approval script (`enhance/approval.js`) draws: the operation as its
 * renderer showed it when the approval was filed, its headline and its lines
 * (a change's value beside the one it replaces), each string set as text;
 * whether the reader filed it themselves; how many approvals it needs and
 * holds; and the requester's note, apart from the operation, as a quotation
 * attributed to the requester. This server render holds none of it: the
 * operation's part is drawn hidden, with its template, and a note says the
 * page shows it with JavaScript on.
 *
 * - "Approve with a passkey" answers the step with `decision=approve` and an
 *   assertion of the read's options (`enhance/passkey.js`). The button is
 *   drawn disabled; the approval script enables it once the operation is on
 *   the page, so no approval is given for an operation the page did not
 *   show. A refused assertion comes back as `invalid_credentials`, with a
 *   new challenge.
 * - "Decline" answers `decision=deny`: the approval is declined for good. It
 *   is a plain form, and works without JavaScript, as the contract says.
 * - "Decide later" cancels the interaction: nothing is decided, and the
 *   approval stays pending until it expires.
 *
 * A change the person asked for on their own account (#1665,
 * `operationOf: 'account'`) has the same page in words of its own: nobody
 * else asked or approves, so it leaves out who asked besides the person, and
 * the count of approvals. It recommends a separate device, and says why
 * (ADR-015 Decision 10): WebAuthn cannot enforce one.
 *
 * The line under the buttons' row says when the request expires, from the
 * read's `expiresAt`, which the approval ends; the script counts it down and,
 * once it passes, says so and disables "Approve".
 */
/**
 * The milliseconds left until `expiresAt` by this server's clock, for the page's script to count
 * down from its own clock's now: a browser clock set wrong then moves no deadline. Undefined
 * for a time that does not parse, where the script reads `expiresAt` itself.
 */
export function timeLeft(
  expiresAt: string,
  now = Date.now()
): number | undefined {
  const left = Date.parse(expiresAt) - now;
  return Number.isNaN(left) ? undefined : Math.max(0, left);
}

export function ApprovalScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich, locale } = useTranslator();
  const params = approvalParams(interaction);
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const { csrf } = interaction;
  const own = approvesOwnChange(interaction);
  // The page's own member: the browser gets the WebAuthn options alone.
  const { operationOf: _, ...options } = params;
  return (
    <div className="flex flex-col gap-6" data-approval="">
      <div className="flex flex-col gap-2">
        <Heading level={1}>
          {own
            ? t('ceremony.approval.account.heading')
            : t('ceremony.approval.heading')}
        </Heading>
        <Text tone="muted">
          {own
            ? t('ceremony.approval.account.lead')
            : t('ceremony.approval.lead')}
        </Text>
        <Text data-approval-own="true" hidden>
          {t('ceremony.approval.requester.own')}
        </Text>
        {own ? null : (
          <Text data-approval-own="false" hidden>
            {t('ceremony.approval.requester.other')}
          </Text>
        )}
      </div>
      <StepError
        id="approval-error"
        interaction={interaction}
        text={
          interaction.error === 'invalid_credentials'
            ? own
              ? t('ceremony.approval.account.error')
              : t('ceremony.approval.error')
            : undefined
        }
      />
      <Alert
        variant="warning"
        title={t('ceremony.approval.expired.title')}
        data-approval-expired=""
        hidden
      >
        <span>
          {own
            ? t('ceremony.approval.account.expired.description')
            : t('ceremony.approval.expired.description')}
        </span>
      </Alert>
      <Alert
        variant="error"
        title={t('ceremony.approval.failed.title')}
        data-approval-failed=""
        hidden
      >
        <span>{t('ceremony.approval.failed.description')}</span>
      </Alert>
      <Text data-approval-pending="">{t('ceremony.approval.pending')}</Text>
      <section
        className="border-border rounded-surface flex flex-col gap-4 border p-4"
        aria-labelledby="approval-operation"
        data-approval-operation=""
        hidden
      >
        <div className="flex flex-col gap-1">
          <Heading
            level={2}
            id="approval-operation"
            className="font-sans text-lg leading-snug font-semibold"
          >
            {t('ceremony.approval.operation.heading')}
          </Heading>
          <p
            className="text-foreground font-semibold wrap-anywhere"
            dir="auto"
            data-approval-headline=""
          />
        </div>
        <dl className="flex flex-col gap-3" data-approval-fields="" />
        <template data-approval-field="">
          <div className="flex flex-col gap-0.5">
            <dt
              className="text-muted-foreground text-sm wrap-anywhere"
              dir="auto"
              data-field="label"
            />
            <dd
              className="text-foreground wrap-anywhere"
              dir="auto"
              data-field="value"
            />
            <dd
              className="text-muted-foreground text-sm wrap-anywhere"
              data-field="before"
            >
              {rich('ceremony.approval.field.before', {
                value: () => <span dir="auto" data-field="before-value" />,
              })}
            </dd>
          </div>
        </template>
        <template data-approval-empty="">
          <span className="text-muted-foreground italic">
            {t('ceremony.approval.field.empty')}
          </span>
        </template>
        <Text size="sm" tone="muted">
          {rich('ceremony.approval.operation.id', {
            id: () => (
              <code className="font-mono wrap-anywhere" data-approval-id="" />
            ),
          })}
        </Text>
        {(own ? [] : APPROVAL_COUNTS).map((count) => (
          <Text key={count} size="sm" data-approval-count={count} hidden>
            {count === '1-0'
              ? t('ceremony.approval.count.one')
              : count === '2-0'
                ? t('ceremony.approval.count.first-of-two')
                : t('ceremony.approval.count.second-of-two')}
          </Text>
        ))}
      </section>
      {/* The requester's own words: outside the operation's box, never read as part of it. */}
      <figure
        className="border-border flex flex-col gap-1 border-s-4 ps-3"
        data-approval-note=""
        hidden
      >
        <figcaption className="text-muted-foreground text-sm">
          <span data-approval-own="true" hidden>
            {t('ceremony.approval.note.own')}
          </span>
          {own ? null : (
            <span data-approval-own="false" hidden>
              {t('ceremony.approval.note.other')}
            </span>
          )}
        </figcaption>
        <blockquote
          className="text-body wrap-anywhere"
          dir="auto"
          data-approval-note-text=""
        />
      </figure>
      <Text size="sm" data-approval-expires-line="">
        {rich('ceremony.approval.expires', {
          when: () => (
            <time
              dateTime={interaction.expiresAt}
              data-approval-expires=""
              data-approval-left={timeLeft(interaction.expiresAt)}
            >
              {expiresIn(locale, interaction.expiresAt)}
            </time>
          ),
        })}
      </Text>
      {own ? (
        <Alert
          variant="info"
          title={t('ceremony.approval.account.device.title')}
        >
          <span>{t('ceremony.approval.account.device.description')}</span>
        </Alert>
      ) : null}
      <PasskeyGetControl
        interactionId={interactionId}
        interaction={interaction}
        way="approval"
        assertion={{
          step: APPROVAL_STEP,
          options,
          fields: { decision: 'approve' },
          submit: t('ceremony.approval.approve'),
          held: true,
        }}
      />
      <StepForm
        interactionId={interactionId}
        interaction={{ step: APPROVAL_STEP, csrf }}
        className="flex flex-col gap-2"
      >
        <input type="hidden" name="decision" value="deny" />
        <Button
          type="submit"
          variant="outline"
          className="w-full"
          aria-describedby="decline-hint"
        >
          {t('ceremony.approval.decline')}
        </Button>
        <Text id="decline-hint" size="sm" tone="muted">
          {t('ceremony.approval.decline.hint')}
        </Text>
      </StepForm>
      <CancelForm interactionId={interactionId} interaction={interaction}>
        <Button
          type="submit"
          variant="ghost"
          className="w-full"
          aria-describedby="later-hint"
        >
          {t('ceremony.approval.later')}
        </Button>
        <Text id="later-hint" size="sm" tone="muted" className="text-center">
          {t('ceremony.approval.later.hint')}
        </Text>
      </CancelForm>
    </div>
  );
}

import { Alert, Button, buttonVariants, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import { startPagePath } from '../../contract';
import type { ScreenProps } from '../registry';
import { PathForm, StepError } from '../sign-in/parts';
import { IDENTIFIER_STEP } from '../sign-in/steps';

/**
 * The account chooser (#658; ADR-020 §3, ADR-019 Decisions 3 and 6): the
 * `select_account` step, "Choose an account" for `prompt=select_account`.
 *
 * - Which accounts are signed in is personal data, which this app's server
 *   never reads (ADR-019 Decision 6): the page is drawn with an empty, hidden
 *   list and the row as a `<template>`, and the page's script
 *   (`enhance/select-account.js`) reads the list with the flow cookie and
 *   draws one row per account.
 * - A row is one plain form that posts the step, its CSRF value and the
 *   account's opaque reference, with two submit buttons: the account itself,
 *   with its state (signed in, and whether this browser used it last), goes
 *   on with it; "Sign out of this account" sends the decision `sign_out`,
 *   and the page comes back with the accounts left. Each sign-out button's
 *   accessible name holds the account it signs out.
 * - "Use another account" answers the `identifier` step: the sign-in starts,
 *   and no session ends. It is on the page the server drew, so it works
 *   without JavaScript, when a `<noscript>` line says why no account is
 *   listed.
 * - A browser with no account left has nothing to choose: the script sends
 *   "Use another account" by itself. The page also holds, hidden, the message
 *   of a list that could not be loaded, with "Try again", and the one of a
 *   sign-in that has ended, which leaves nothing else to press.
 */
export function SelectAccountScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6" data-chooser="">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.select-account.heading')}</Heading>
        <Text tone="muted" data-chooser-open="">
          {t('ceremony.select-account.lead')}
        </Text>
      </div>
      <StepError
        id="select-account-error"
        interaction={interaction}
        text={
          interaction.error === 'account_unavailable'
            ? t('ceremony.select-account.error.unavailable')
            : undefined
        }
      />
      <noscript>
        <Text>{t('ceremony.select-account.needs-script')}</Text>
      </noscript>
      <Text role="status" data-chooser-loading="" hidden>
        {t('ceremony.select-account.loading')}
      </Text>
      <Alert
        variant="error"
        title={t('ceremony.select-account.failed.title')}
        data-chooser-failed=""
        hidden
      >
        <span>{t('ceremony.select-account.failed.description')}</span>
        <a
          href={startPagePath(interactionId)}
          className={buttonVariants({
            variant: 'outline',
            size: 'sm',
            className: 'mt-1 w-fit',
          })}
        >
          {t('ceremony.select-account.failed.retry')}
        </a>
      </Alert>
      <Alert
        variant="error"
        title={t('ceremony.error.ended.title')}
        data-chooser-ended=""
        hidden
      >
        <span>{t('ceremony.error.ended.description')}</span>
        <span>{t('ceremony.error.ended.action')}</span>
      </Alert>
      <ul
        aria-label={t('ceremony.select-account.list-label')}
        className="flex flex-col gap-3"
        data-chooser-list=""
        hidden
      />
      <template data-chooser-row="">
        <li className="border-border rounded-surface border">
          <StepForm
            interactionId={interactionId}
            interaction={interaction}
            className="flex flex-col"
          >
            <input type="hidden" name="account" />
            <Button
              type="submit"
              variant="ghost"
              className="w-full flex-col items-start gap-0.5 px-4 py-3 text-start"
            >
              <strong
                className="text-foreground wrap-anywhere"
                dir="auto"
                data-row="identifier"
              />
              <span
                className="text-muted-foreground font-normal"
                data-row="current"
              >
                {t('ceremony.select-account.state.current')}
              </span>
              <span
                className="text-muted-foreground font-normal"
                data-row="signed-in"
              >
                {t('ceremony.select-account.state.signed-in')}
              </span>
            </Button>
            <Button
              type="submit"
              name="decision"
              value="sign_out"
              variant="ghost"
              size="sm"
              className="border-t-border w-full justify-start px-4 py-2"
              data-row="sign-out"
            >
              {t('ceremony.select-account.sign-out')}
            </Button>
          </StepForm>
        </li>
      </template>
      <div data-chooser-open="" data-chooser-another="">
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={IDENTIFIER_STEP}
        >
          {t('ceremony.sign-in.add-account')}
        </PathForm>
      </div>
    </div>
  );
}

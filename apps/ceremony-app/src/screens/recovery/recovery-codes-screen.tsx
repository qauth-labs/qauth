import { Alert, Button, buttonVariants, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import { RECOVERY_CODES_FILE_NAME, recoveryCodesPath } from '../../contract';
import type { ScreenProps } from '../registry';
import { codesShown } from './steps';

/**
 * "Save your recovery codes" (#650; ADR-020 §3, ADR-017 Decision 8): the
 * `recovery_codes` step, a new set of ten codes shown once, after the first
 * second factor is set up and at the registration of a passkey-only account.
 * The account console's regeneration (#687) shows a set the same way.
 *
 * - The codes are personal data, which this app's server never reads
 *   (ADR-019 Decision 6): the list is rendered empty and hidden, and the
 *   page's script (`enhance/recovery-codes.js`) fills it from the personal
 *   read and shows it, with "Copy the codes" and "Print the codes". The
 *   first read takes the codes (#650): the interaction keeps them no longer.
 * - "Download the codes" is a plain link to the Interaction API's download, a
 *   text file of the codes, so it works without JavaScript; it shares the
 *   take with the personal read. With JavaScript the script points it at the
 *   codes it read instead, so the page reads them once.
 * - Once a read took them, as on a reload, the step read says `shown`: the
 *   page draws no list and no download, and says the codes were shown, with
 *   "Cancel sign-in" for a person who did not save them. A new sign-in shows
 *   a new set, since this one was never confirmed. The script draws the same
 *   when its own read is refused.
 * - The step ends only with the confirmation, a required checkbox in the same
 *   form as "Continue": no control skips it, a passkey-only account's first
 *   set included, and the engine refuses an answer without it.
 * - Neither the codes nor anything of them is ever in a URL: the page's
 *   address is the interaction's, and the download's names no code.
 */
export function RecoveryCodesScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t } = useTranslator();
  const shown = codesShown(interaction);
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.recovery-codes.heading')}</Heading>
        <Text tone="muted">{t('ceremony.recovery-codes.lead')}</Text>
      </div>
      {shown ? null : (
        <div className="flex flex-col gap-4" data-codes-unshown="">
          <Text>{t('ceremony.recovery-codes.once')}</Text>
          <div data-print-area="" hidden>
            <p className="hidden font-medium print:block">
              {t('ceremony.recovery-codes.list-label')}
            </p>
            <ol
              aria-label={t('ceremony.recovery-codes.list-label')}
              className="rounded-control border-border bg-muted grid grid-cols-[repeat(auto-fill,minmax(19ch,1fr))] gap-x-4 gap-y-1 border p-4 font-mono text-base whitespace-nowrap print:border-0 print:bg-transparent"
              data-codes=""
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              data-copy-codes=""
              data-copied={t('ceremony.recovery-codes.copied')}
              hidden
            >
              {t('ceremony.recovery-codes.copy')}
            </Button>
            <Button type="button" variant="outline" data-print-codes="" hidden>
              {t('ceremony.recovery-codes.print')}
            </Button>
            <a
              href={recoveryCodesPath(interactionId)}
              download={RECOVERY_CODES_FILE_NAME}
              className={buttonVariants({ variant: 'outline' })}
              data-download-codes=""
            >
              {t('ceremony.recovery-codes.download')}
            </a>
          </div>
          <span role="status" className="sr-only" data-codes-status="" />
        </div>
      )}
      <div className="flex flex-col gap-3" data-codes-shown="" hidden={!shown}>
        <Alert variant="info">{t('ceremony.recovery-codes.shown')}</Alert>
      </div>
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
      >
        <label
          htmlFor="recovery-codes-saved"
          className="text-body flex w-fit cursor-pointer items-start gap-2 text-sm"
        >
          <input
            id="recovery-codes-saved"
            type="checkbox"
            name="acknowledged"
            value="true"
            required
            className="accent-primary mt-0.5 size-4 shrink-0 cursor-pointer"
          />
          <span>{t('ceremony.recovery-codes.confirm')}</span>
        </label>
        <Button type="submit">{t('ceremony.recovery-codes.submit')}</Button>
      </StepForm>
      <div data-codes-shown="" hidden={!shown}>
        <CancelForm interactionId={interactionId} interaction={interaction}>
          <Button type="submit" variant="ghost" className="w-full">
            {t('ceremony.recovery-codes.cancel')}
          </Button>
        </CancelForm>
      </div>
    </div>
  );
}

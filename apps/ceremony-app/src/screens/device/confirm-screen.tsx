import {
  Alert,
  Button,
  buttonVariants,
  Heading,
  Text,
  VisuallyHidden,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import { StepForm } from '../../components/step-form';
import { deviceDetailsPath, startPagePath } from '../../contract';
import { ClientBlock } from '../consent/client-block';
import { plainText } from '../consent/display';
import type { ScreenProps } from '../registry';
import { deviceConfirmParams } from './steps';

const MINUTE_S = 60;

/**
 * How long ago the device asked, in the words of the page's `locale` ("2
 * minutes ago"), by this server's clock when it drew the page: in seconds
 * under a minute, else in whole minutes. A time ahead of this clock is "now".
 */
export function startedAgo(
  locale: string,
  requestedAt: string,
  now = Date.now()
): string {
  const seconds = Math.max(
    0,
    Math.floor((now - Date.parse(requestedAt)) / 1000)
  );
  const inMinutes = seconds >= MINUTE_S;
  return new Intl.RelativeTimeFormat(locale, { numeric: 'auto' }).format(
    -(inMinutes ? Math.floor(seconds / MINUTE_S) : seconds),
    inMinutes ? 'minute' : 'second'
  );
}

/**
 * The confirmation of a device code (#661; ADR-020 §3, RFC 8628 §5.4): the
 * control against a code someone else started and passed on. It is asked
 * always, also after `verification_uri_complete`, and nothing on the page
 * answers it by itself; the consent follows it, always.
 *
 * - The warning comes first, then the code, to compare with the device's.
 * - Who the app is, as the consent shows it (`ClientBlock`): the verified
 *   domain first, or that the app is unverified. A verified domain alone does
 *   not stop a real app's code being passed to someone, which is why the
 *   rest of the page is there.
 * - Where the request came from. When it started is in the read. The
 *   approximate location, the network and the user agent are personal data,
 *   which this app's server never has (ADR-019 Decision 6): the page's script
 *   (`enhance/device-confirm.js`) fills them in from the personal read, and
 *   holds "Continue" back until it has, and for a second after
 *   (`enhance/consent.js`). Each row is drawn as unknown, which
 *   is what it stays when the server knows nothing, with a hidden line that
 *   says who declared the value, for the script to show beside one.
 * - When that read failed, "Continue" stays held back, with a way to try
 *   again: otherwise whoever sent the code could have the read fail, and the
 *   person would go on without having seen where the request came from.
 * - Without JavaScript nothing can hold "Continue" back: the page asks the
 *   person to look first, and links to the same data as plain text
 *   (`interactions.deviceDetails.get`), above the buttons.
 * - "Continue" and "Deny" are two submit buttons of one plain form, the same
 *   size, so denying is as plain a choice.
 */
export function DeviceConfirmScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t, rich, locale } = useTranslator();
  const params = deviceConfirmParams(interaction);
  // A read without them shows the error page instead (`screenFor`).
  if (params === undefined) return null;
  return (
    <div className="flex flex-col gap-6" data-device="">
      <Heading level={1}>{t('ceremony.device.confirm.heading')}</Heading>
      {/* Part of the page, not news: a note, as the client block's are. */}
      <Alert variant="warning" role="note" data-device-warning="">
        <span>{t('ceremony.device.confirm.warning')}</span>
      </Alert>
      <div className="flex flex-col gap-1">
        <Text id="device-user-code" size="sm" tone="muted">
          {t('ceremony.device.confirm.code')}
        </Text>
        <p
          className="text-foreground font-mono text-2xl font-semibold tracking-widest"
          aria-describedby="device-user-code"
          data-user-code=""
        >
          {plainText(params.user_code)}
        </p>
      </div>
      <Section id="device-app" heading={t('ceremony.device.confirm.app')}>
        <ClientBlock
          {...(interaction.client === undefined
            ? {}
            : { client: interaction.client })}
        />
      </Section>
      <Section
        id="device-request"
        heading={t('ceremony.device.request.heading')}
      >
        <div>
          <Text data-device-started="">
            {rich('ceremony.device.request.started', {
              when: () => (
                <time dateTime={params.requested_at}>
                  {startedAgo(locale, params.requested_at)}
                </time>
              ),
            })}
          </Text>
          {/* On the page from the start, so a screen reader hears what the script shows in it. */}
          <div role="status">
            <Text tone="muted" className="mt-2" data-device-loading="" hidden>
              {t('ceremony.device.request.loading')}
            </Text>
            <VisuallyHidden data-device-loaded="" hidden>
              {t('ceremony.device.request.loaded')}
            </VisuallyHidden>
          </div>
        </div>
        <Alert
          variant="error"
          title={t('ceremony.device.request.failed.title')}
          data-device-failed=""
          hidden
        >
          <span>{t('ceremony.device.request.failed')}</span>
          <a
            href={startPagePath(interactionId)}
            className={buttonVariants({
              variant: 'outline',
              size: 'sm',
              className: 'border-input! mt-1 w-fit',
            })}
          >
            {t('ceremony.device.request.retry')}
          </a>
        </Alert>
        <dl className="flex flex-col gap-3" data-device-details="" hidden>
          <Detail
            name="location"
            label={t('ceremony.device.request.location')}
            unknown={t('ceremony.device.request.location.unknown')}
            note={t('ceremony.device.request.location.note')}
          />
          <Detail
            name="network"
            label={t('ceremony.device.request.network')}
            unknown={t('ceremony.device.request.network.unknown')}
            note={t('ceremony.device.request.network.note')}
          />
          <Detail
            name="user-agent"
            label={t('ceremony.device.request.user-agent')}
            unknown={t('ceremony.device.request.user-agent.unknown')}
            note={t('ceremony.device.request.user-agent.note')}
          />
        </dl>
        <div className="flex flex-col gap-2" data-device-text="">
          <Text>{t('ceremony.device.request.check')}</Text>
          <a
            href={deviceDetailsPath(interactionId)}
            // `!`: the button's base classes hold a transparent border, which wins by its place in the CSS.
            className={buttonVariants({
              variant: 'outline',
              className: 'border-input! self-start',
            })}
          >
            {t('ceremony.device.request.link')}
          </a>
        </div>
      </Section>
      <StepForm interactionId={interactionId} interaction={interaction}>
        <div className="grid grid-cols-2 gap-3">
          <Button type="submit" name="decision" value="deny" variant="outline">
            {t('ceremony.device.confirm.deny')}
          </Button>
          <Button type="submit" name="decision" value="confirm">
            {t('ceremony.device.confirm.continue')}
          </Button>
        </div>
      </StepForm>
    </div>
  );
}

/** A part of the screen with a heading of its own. */
function Section({
  id,
  heading,
  children,
}: {
  readonly id: string;
  readonly heading: string;
  readonly children: ReactNode;
}) {
  return (
    <section className="flex flex-col gap-2" aria-labelledby={id}>
      <Heading
        level={2}
        id={id}
        className="font-sans text-lg leading-snug font-semibold"
      >
        {heading}
      </Heading>
      {children}
    </section>
  );
}

/**
 * One row of where the request came from, for the page's script to fill in:
 * drawn as unknown, with its note hidden. The script puts a value it read in
 * the row (`data-device-<name>`) as text, and shows the note after it.
 */
function Detail({
  name,
  label,
  unknown,
  note,
}: {
  readonly name: 'location' | 'network' | 'user-agent';
  readonly label: string;
  readonly unknown: string;
  readonly note: string;
}) {
  return (
    <div className="flex flex-col gap-0.5">
      <dt className="text-muted-foreground text-sm">{label}</dt>
      <dd
        className="text-foreground wrap-anywhere"
        dir="auto"
        {...{ [`data-device-${name}`]: '' }}
      >
        {unknown}
      </dd>
      <dd className="text-muted-foreground text-sm" hidden>
        {note}
      </dd>
    </div>
  );
}

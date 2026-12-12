import { buttonVariants, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { TotpCodeField } from '../reset/totp-form';

/** How large the QR code is drawn, in CSS pixels: big enough for a phone's camera across a desk. */
const QR_CODE_SIZE = 200;

/**
 * Setting up an authenticator app (#654; ADR-020 §3): scan a QR code, or
 * enter the key by hand, then type the first code. The set-up page's form
 * holds it, and the account console's management of its authenticator app
 * (ACC-07) draws the same three parts around its own form.
 *
 * - The QR code is an image of the realm origin, `qrSrc`, that the auth
 *   server draws from the step's `otpauth://` URI (`interactions.qrCode.get`),
 *   so it is there without JavaScript; this app's server never reads the
 *   secret (ADR-019 Decision 6). It is drawn dark on light in both modes, as a
 *   camera reads it best.
 * - The key as text is personal data, filled in by the page's script from the
 *   personal read (`data-personal="secret"`), which also shows its line.
 *   Without JavaScript the line stays hidden, and "Show the key as text" is a
 *   plain link to the auth server's key read, `keyHref`
 *   (`interactions.totpKey.get`), which the browser shows as plain text;
 *   `app.css` hides the link once the line is shown.
 * - The parameters are fixed (SHA-1, six digits, 30 seconds; ADR-020 §3): the
 *   panel offers no choice. Apps that ask are told to pick a time-based key.
 * - The first code's field is the TOTP code field, described by the step's
 *   error when there is one.
 */
export function TotpSetupPanel({
  qrSrc,
  keyHref,
  digits,
  idPrefix,
  errorId,
}: {
  readonly qrSrc: string;
  readonly keyHref: string;
  readonly digits: number;
  readonly idPrefix: string;
  readonly errorId?: string;
}) {
  const { t } = useTranslator();
  return (
    <ol className="marker:text-muted-foreground flex list-decimal flex-col gap-5 ps-5">
      {/* A list item keeps its number only as a list item: each lays out its parts inside. */}
      <li>
        <div className="flex flex-col gap-3">
          <Text>{t('ceremony.totp-setup.scan')}</Text>
          <img
            src={qrSrc}
            alt={t('ceremony.totp-setup.qr')}
            width={QR_CODE_SIZE}
            height={QR_CODE_SIZE}
            className="rounded-control border-border border bg-white"
            data-qr-code=""
          />
        </div>
      </li>
      <li>
        <div className="flex flex-col gap-2">
          <Text>{t('ceremony.totp-setup.key-intro')}</Text>
          <p data-personal-line="" hidden>
            <code
              className="rounded-control border-border bg-muted text-foreground block border px-3 py-2 font-mono text-base tracking-wider wrap-anywhere select-all"
              data-personal="secret"
            />
          </p>
          <a
            href={keyHref}
            className={`${buttonVariants({ variant: 'outline' })} self-start`}
            data-personal-missing=""
          >
            {t('ceremony.totp-setup.key-link')}
          </a>
        </div>
      </li>
      <li>
        <TotpCodeField
          idPrefix={idPrefix}
          hint={t('ceremony.totp-setup.hint', { digits })}
          digits={digits}
          {...(errorId === undefined ? {} : { errorId })}
        />
      </li>
    </ol>
  );
}

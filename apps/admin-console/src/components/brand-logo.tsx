import { Alert, Button, Link } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { type ChangeEvent, useId, useState } from 'react';

import type { BrandLogo, BrandLogoResult, BrandLogosView } from '../server/brand-logo';
import {
  BRAND_LOGO_ACTION_PATH,
  BRAND_LOGO_MAX_BYTES,
  BRAND_LOGO_MEDIA_TYPE,
  BRAND_LOGO_SCHEMES,
  brandLogoImageHref,
  type BrandLogoScheme,
  hasPngSignature,
} from '../server/brand-logo-path';
import { ListFailureNotice } from './administration';
import { SettingsSection } from './realm-policy';
import { ConfirmRemoval } from './user-credentials';

/**
 * THE BRAND SCREEN'S LOGO SECTION (#695): the realm's logo for light mode and for dark mode,
 * each with its picture, its size, a file field that uploads a new one and a button that removes
 * it. A logo is no realm policy: the admin API's logo operations store it, and each upload or
 * removal is a write the page saves at once, through the console's brand logo route
 * (`POST /actions/brand-logo`, `server/brand-logo.ts`), with no review and no passkey.
 *
 * The page checks a file before it sends it: a PNG (its type and its signature) of at most
 * 256 KiB; anything else is refused at once, and nothing is sent. The admin API checks it again,
 * and re-encodes it. The picture loads from the console's own origin
 * (`/settings/brand/logo/<scheme>`), since the console's policy allows no other image source.
 */

/** Where docs.qauth.dev explains the brand logo: its section of the admin API reference. */
export const BRAND_LOGO_DOCS = 'https://docs.qauth.dev/reference/admin-api/#the-brand-logo';

/** What the brand logo route takes from the page, besides the check value. */
type BrandLogoBody =
  | { readonly action: 'put'; readonly ifMatch: string; readonly image: string }
  | { readonly action: 'delete' };

/** Post an upload or a removal to the brand logo route from the console's own page. */
async function postBrandLogo(body: Record<string, unknown>): Promise<BrandLogoResult> {
  const response = await fetch(BRAND_LOGO_ACTION_PATH, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
  });
  if (response.status === 401) return { kind: 'signedOut' };
  return (await response.json()) as BrandLogoResult;
}

/** `bytes` as base64, a stretch at a time, so a large file never overflows the call stack. */
export function base64Of(bytes: Uint8Array): string {
  let binary = '';
  for (let at = 0; at < bytes.length; at += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(at, at + 0x8000));
  }
  return btoa(binary);
}

/** A stored size in KiB, with one decimal, as the screen shows it. */
export const kibibytesOf = (size: number) => (size / 1024).toFixed(1);

/** What the page says of a refused upload or removal. */
function refusalText(t: Translator['t'], result: Exclude<BrandLogoResult, { kind: 'done' }>) {
  if (result.kind === 'signedOut') return t('admin.brand.logo.signed-out');
  if (result.status === 422 && result.refusal !== undefined) {
    return t('admin.brand.logo.refused-image', { refusal: result.refusal });
  }
  if (result.status === 412) return t('admin.brand.logo.changed');
  if (result.status === 413) return t('admin.brand.logo.too-large');
  return t('admin.brand.logo.refused', { errorCode: result.code });
}

/** Where one logo's upload or removal stands. */
type LogoState =
  | { readonly kind: 'idle' }
  | { readonly kind: 'busy' }
  | { readonly kind: 'done'; readonly removed: boolean }
  | { readonly kind: 'failed'; readonly message: string };

export interface BrandLogoSectionProps {
  /** The check value of the page's posts. */
  readonly csrf: string;
  /** The realm the page acts on. */
  readonly realmId: string;
  /** The realm the picture's address names: the one the page acts on, when it is not the console's own. */
  readonly realmQuery?: string;
  /** The realm's logos, as the page loaded them. */
  readonly logos: BrandLogosView;
}

/** The logo section: a row for each colour scheme, or why the logos could not be read. */
export function BrandLogoSection({ csrf, realmId, realmQuery, logos }: BrandLogoSectionProps) {
  const { t } = useTranslator();
  return (
    <SettingsSection heading={t('admin.brand.logo.section')} body={t('admin.brand.logo.body')}>
      {logos.kind === 'shown' ? (
        BRAND_LOGO_SCHEMES.map((scheme) => (
          <BrandLogoRow
            key={scheme}
            scheme={scheme}
            saved={logos[scheme]}
            csrf={csrf}
            realmId={realmId}
            {...(realmQuery === undefined ? {} : { realmQuery })}
          />
        ))
      ) : (
        <ListFailureNotice failure={logos} refused={t('admin.brand.logo.refused-read')} />
      )}
    </SettingsSection>
  );
}

/**
 * One scheme's logo, drawn as a setting row is: its name, the picture and its size (or that there
 * is none), the file field and Remove, what the last change answered, the explanation and the
 * docs link.
 */
function BrandLogoRow({
  scheme,
  saved,
  csrf,
  realmId,
  realmQuery,
}: {
  readonly scheme: BrandLogoScheme;
  readonly saved: BrandLogo | null;
  readonly csrf: string;
  readonly realmId: string;
  readonly realmQuery?: string;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [logo, setLogo] = useState<BrandLogo | null>(saved);
  const [state, setState] = useState<LogoState>({ kind: 'idle' });
  const [confirming, setConfirming] = useState(false);
  const light = scheme === 'light';
  const label = light ? t('admin.brand.logo.light') : t('admin.brand.logo.dark');
  const labelId = `${id}-label`;
  const inputId = `${id}-input`;
  const summaryId = `${id}-summary`;
  const errorId = `${id}-error`;
  const busy = state.kind === 'busy';
  const failed = (message: string) => setState({ kind: 'failed', message });

  const send = async (body: BrandLogoBody) => {
    setState({ kind: 'busy' });
    let result: BrandLogoResult;
    try {
      result = await postBrandLogo({ csrf, realmId, scheme, ...body });
    } catch {
      failed(t('admin.brand.logo.lost'));
      return;
    }
    if (result.kind === 'done') {
      setLogo(result.logo);
      setState({ kind: 'done', removed: result.logo === null });
      return;
    }
    failed(refusalText(t, result));
  };

  const upload = async (file: File) => {
    // Refused at once, with nothing sent: a file that is not a PNG, or one over 256 KiB.
    if (file.type !== BRAND_LOGO_MEDIA_TYPE) return failed(t('admin.brand.logo.not-png'));
    if (file.size > BRAND_LOGO_MAX_BYTES) return failed(t('admin.brand.logo.too-large'));
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(await file.arrayBuffer());
    } catch {
      return failed(t('admin.brand.logo.unreadable'));
    }
    if (!hasPngSignature(bytes)) return failed(t('admin.brand.logo.not-png'));
    // The logo it replaces, as the page knows it: another stored meanwhile is refused (412).
    await send({
      action: 'put',
      ifMatch: logo === null ? '"none"' : `"${logo.sha256}"`,
      image: base64Of(bytes),
    });
  };

  const chosen = (event: ChangeEvent<HTMLInputElement>) => {
    const input = event.currentTarget;
    const file = input.files?.[0];
    if (file === undefined) return;
    void upload(file).finally(() => {
      // The same file may be chosen again after a refusal.
      input.value = '';
    });
  };

  const describedBy = [summaryId, state.kind === 'failed' ? errorId : null]
    .filter(Boolean)
    .join(' ');
  return (
    <div
      role="group"
      aria-labelledby={labelId}
      data-brand-logo={scheme}
      className="border-border flex flex-col gap-3 border-b py-4"
    >
      <span id={labelId} className="text-foreground text-sm font-medium">
        {label}
      </span>
      {logo === null ? (
        <p className="text-muted-foreground text-sm" data-logo-none="">
          {t('admin.brand.logo.none')}
        </p>
      ) : (
        <div className="flex flex-wrap items-center gap-3">
          <img
            src={brandLogoImageHref(scheme, logo.sha256, realmQuery)}
            alt={light ? t('admin.brand.logo.alt-light') : t('admin.brand.logo.alt-dark')}
            width={logo.width}
            height={logo.height}
            className={
              light
                ? 'rounded-control border-border h-auto max-h-24 w-auto max-w-full border bg-[#ffffff] object-contain p-2'
                : 'rounded-control border-border h-auto max-h-24 w-auto max-w-full border bg-[#0f172a] object-contain p-2'
            }
          />
          <span className="text-foreground text-sm" data-logo-details="">
            {t('admin.brand.logo.details', {
              width: logo.width,
              height: logo.height,
              kibibytes: kibibytesOf(logo.size),
            })}
          </span>
        </div>
      )}
      <div className="flex flex-wrap items-end gap-3">
        <div className="flex min-w-0 flex-col gap-1.5">
          <label htmlFor={inputId} className="text-foreground text-sm font-medium">
            {light ? t('admin.brand.logo.upload-light') : t('admin.brand.logo.upload-dark')}
          </label>
          <input
            id={inputId}
            type="file"
            accept={BRAND_LOGO_MEDIA_TYPE}
            disabled={busy}
            aria-describedby={describedBy}
            aria-invalid={state.kind === 'failed' ? true : undefined}
            onChange={chosen}
            className="text-foreground file:rounded-control file:border-input file:bg-background file:text-foreground max-w-full text-sm file:mr-3 file:min-h-10 file:border file:px-3 file:text-sm disabled:opacity-60"
          />
        </div>
        {logo === null ? null : (
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => setConfirming(true)}
          >
            {light ? t('admin.brand.logo.remove-light') : t('admin.brand.logo.remove-dark')}
          </Button>
        )}
      </div>
      {state.kind === 'busy' ? <Alert variant="info">{t('admin.brand.logo.saving')}</Alert> : null}
      {state.kind === 'done' ? (
        <Alert variant="success">
          {state.removed ? t('admin.brand.logo.removed') : t('admin.brand.logo.saved')}
        </Alert>
      ) : null}
      {state.kind === 'failed' ? (
        <Alert variant="error" id={errorId}>
          {state.message}
        </Alert>
      ) : null}
      <p id={summaryId} className="text-muted-foreground text-sm">
        {t('admin.brand.logo.summary')}
      </p>
      <Link
        href={BRAND_LOGO_DOCS}
        className="self-start text-sm"
        aria-label={t('ui.setting-row.docs-label', { setting: label })}
      >
        {t('ui.setting-row.docs')}
      </Link>
      {confirming ? (
        <ConfirmRemoval
          title={
            light
              ? t('admin.brand.logo.confirm-title-light')
              : t('admin.brand.logo.confirm-title-dark')
          }
          confirmLabel={t('admin.brand.logo.confirm')}
          onCancel={() => setConfirming(false)}
          onConfirm={() => {
            setConfirming(false);
            void send({ action: 'delete' });
          }}
        >
          {t('admin.brand.logo.confirm-body')}
        </ConfirmRemoval>
      ) : null}
    </div>
  );
}

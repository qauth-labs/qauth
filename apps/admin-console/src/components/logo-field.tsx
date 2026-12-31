import { Alert, Button, Link } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { type ChangeEvent, useEffect, useId, useRef, useState } from 'react';

import {
  hasPngSignature,
  LOGO_MAX_BYTES,
  LOGO_MEDIA_TYPE,
} from '../server/logo-image';
import type { LogoChange, LogoResult } from '../server/logo-store';
import { focusIsLost } from './review-focus';
import { ConfirmRemoval } from './user-credentials';

/**
 * ONE LOGO'S ROW, drawn as a setting row is: its name, the picture and its size (or that there is
 * none), the file field and Remove, what the last change answered, the explanation and the docs
 * link. The brand screen shows one for each colour scheme (#695), a client's page one (#1511).
 *
 * The page checks a file before it sends it: a PNG (its type and its signature) of at most
 * 256 KiB; anything else is refused at once, and nothing is sent. The admin API checks it again,
 * and re-encodes it. Each upload or removal is a write the row saves at once, through its console
 * route ({@link postLogoChange}), with no review and no passkey. The picture loads from the
 * console's own origin, since the console's policy allows no other image source.
 */

/** Post an upload or a removal to a logo route from the console's own page. */
export async function postLogoChange<Logo>(
  route: string,
  body: Readonly<Record<string, unknown>>
): Promise<LogoResult<Logo>> {
  const response = await fetch(route, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
  });
  if (response.status === 401) return { kind: 'signedOut' };
  return (await response.json()) as LogoResult<Logo>;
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
const kibibytesOf = (size: number) => (size / 1024).toFixed(1);

/** What the page says of a refused upload or removal. */
function refusalText(
  t: Translator['t'],
  result: Exclude<LogoResult<unknown>, { readonly kind: 'done' }>
) {
  if (result.kind === 'signedOut') return t('admin.brand.logo.signed-out');
  if (result.status === 422 && result.refusal !== undefined) {
    return t('admin.brand.logo.refused-image', { refusal: result.refusal });
  }
  if (result.status === 412) return t('admin.brand.logo.changed');
  if (result.status === 413) return t('admin.brand.logo.too-large');
  return t('admin.brand.logo.refused', { errorCode: result.code });
}

/** Where the logo's upload or removal stands. */
type LogoState =
  | { readonly kind: 'idle' }
  | { readonly kind: 'busy' }
  | { readonly kind: 'done'; readonly removed: boolean }
  | { readonly kind: 'failed'; readonly message: string };

/** What the row shows of a stored logo. */
interface ShownLogo {
  readonly width: number;
  readonly height: number;
  readonly size: number;
  readonly sha256: string;
}

/** The words of one logo's row, which differ from logo to logo. */
export interface LogoTexts {
  /** The logo's name. */
  readonly label: string;
  /** The picture's text alternative. */
  readonly alt: string;
  /** Shown in place of the picture when there is none. */
  readonly none: string;
  /** The label of the file field. */
  readonly upload: string;
  /** The button that removes the logo. */
  readonly remove: string;
  readonly confirmTitle: string;
  readonly confirmBody: string;
  /** What the logo is, in one sentence or two. */
  readonly summary: string;
}

export interface LogoFieldProps<Logo extends ShownLogo> {
  /** The attributes a test or a check finds the row by, such as `data-brand-logo`. */
  readonly attributes: Readonly<Record<`data-${string}`, string>>;
  readonly texts: LogoTexts;
  /** The page of docs.qauth.dev that explains the logo. */
  readonly docs: string;
  /** The stored logo, as the page loaded it. */
  readonly saved: Logo | null;
  /** The console's own address of the picture whose SHA-256 is given. */
  readonly imageHref: (sha256: string) => string;
  /** The background the picture is drawn on. */
  readonly backdrop: 'light' | 'dark';
  /** Whether no change can be made now. */
  readonly locked?: boolean;
  /** Post a change to the logo's route. */
  readonly send: (change: LogoChange) => Promise<LogoResult<Logo>>;
}

export function LogoField<Logo extends ShownLogo>({
  attributes,
  texts,
  docs,
  saved,
  imageHref,
  backdrop,
  locked = false,
  send: post,
}: LogoFieldProps<Logo>) {
  const { t } = useTranslator();
  const id = useId();
  const [logo, setLogo] = useState<Logo | null>(saved);
  const [state, setState] = useState<LogoState>({ kind: 'idle' });
  const [confirming, setConfirming] = useState(false);
  // Remove goes with the logo it removed: the focus goes to the file field, unless it is elsewhere.
  const fileField = useRef<HTMLInputElement>(null);
  const removed = state.kind === 'done' && state.removed;
  useEffect(() => {
    if (removed && focusIsLost()) fileField.current?.focus();
  }, [removed]);
  const labelId = `${id}-label`;
  const inputId = `${id}-input`;
  const summaryId = `${id}-summary`;
  const errorId = `${id}-error`;
  const busy = locked || state.kind === 'busy';
  const failed = (message: string) => setState({ kind: 'failed', message });

  const send = async (change: LogoChange) => {
    setState({ kind: 'busy' });
    let result: LogoResult<Logo>;
    try {
      result = await post(change);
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
    if (file.type !== LOGO_MEDIA_TYPE)
      return failed(t('admin.brand.logo.not-png'));
    if (file.size > LOGO_MAX_BYTES)
      return failed(t('admin.brand.logo.too-large'));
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
      {...attributes}
      className="border-border flex flex-col gap-3 border-b py-4"
    >
      <span id={labelId} className="text-foreground text-sm font-medium">
        {texts.label}
      </span>
      {logo === null ? (
        <p className="text-muted-foreground text-sm" data-logo-none="">
          {texts.none}
        </p>
      ) : (
        <div className="flex flex-wrap items-center gap-3">
          <img
            src={imageHref(logo.sha256)}
            alt={texts.alt}
            width={logo.width}
            height={logo.height}
            className={
              backdrop === 'light'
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
          <label
            htmlFor={inputId}
            className="text-foreground text-sm font-medium"
          >
            {texts.upload}
          </label>
          <input
            ref={fileField}
            id={inputId}
            type="file"
            accept={LOGO_MEDIA_TYPE}
            disabled={busy}
            aria-describedby={describedBy}
            aria-invalid={state.kind === 'failed' ? true : undefined}
            onChange={chosen}
            className="text-foreground file:rounded-control file:border-input file:bg-background file:text-foreground max-w-full text-sm file:me-3 file:min-h-10 file:border file:px-3 file:text-sm disabled:opacity-60"
          />
        </div>
        {logo === null ? null : (
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => setConfirming(true)}
          >
            {texts.remove}
          </Button>
        )}
      </div>
      {state.kind === 'busy' ? (
        <Alert variant="info">{t('admin.brand.logo.saving')}</Alert>
      ) : null}
      {state.kind === 'done' ? (
        <Alert variant="success">
          {state.removed
            ? t('admin.brand.logo.removed')
            : t('admin.brand.logo.saved')}
        </Alert>
      ) : null}
      {state.kind === 'failed' ? (
        <Alert variant="error" id={errorId}>
          {state.message}
        </Alert>
      ) : null}
      <p id={summaryId} className="text-muted-foreground text-sm">
        {texts.summary}
      </p>
      <Link
        href={docs}
        className="self-start text-sm"
        aria-label={t('ui.setting-row.docs-label', { setting: texts.label })}
      >
        {t('ui.setting-row.docs')}
      </Link>
      {confirming ? (
        <ConfirmRemoval
          title={texts.confirmTitle}
          confirmLabel={t('admin.brand.logo.confirm')}
          onCancel={() => setConfirming(false)}
          onConfirm={() => {
            setConfirming(false);
            void send({ action: 'delete' });
          }}
        >
          {texts.confirmBody}
        </ConfirmRemoval>
      ) : null}
    </div>
  );
}

/**
 * THE BRAND OF A REALM'S MAIL (PRO-14, #637; ADR-020 fork C, ADR-019
 * Decision 7).
 *
 * The engine's mail templates are fixed English text. A realm changes only
 * their look and their name: the logo, the colours, the service's name and a
 * footer notice, from its brand settings (the admin console's brand screen,
 * #693).
 * Brand settings never form or replace a mail's link, code or pass, which the
 * server builds from the realm row (ADR-019 Decision 7), and a mail carries no
 * brand link.
 *
 * {@link resolveMailBrand} reads the settings as the store holds them and
 * keeps only what is safe to put in a mail: a value out of shape falls back to
 * the default rather than reaching the template, so a mail is always sent.
 */

import {
  BRAND_MIN_CONTRAST,
  brandContrastRatio,
} from '@qauth-labs/server-realm-policy';

import type { EmailInlineImage } from '../../types';
import {
  QAUTH_MAIL_LOGO_IMAGE,
  QAUTH_MAIL_LOGO_SIZE,
} from '../templates/qauth-logo';
import { MAIL_COLORS } from '../templates/theme';

/** The realm's logo, as the brand settings name it: a path the realm origin serves. */
export interface MailBrandLogo {
  /**
   * An absolute path on the realm origin (`/assets/brand/logo.png`), never a
   * URL: the template puts it after the realm's issuer, so the image always
   * comes from the realm's own host.
   */
  readonly path: string;
  readonly width: number;
  readonly height: number;
}

/**
 * A logo the mail carries itself, shown through `cid:`: the one an admin
 * uploaded, in place of the name, or QAuth's mark, before the name as text, in
 * the mail of a realm whose name is QAuth's.
 */
export interface MailAttachedLogo {
  readonly image: EmailInlineImage;
  /** The size it is drawn at, in CSS pixels. */
  readonly width: number;
  readonly height: number;
  /** Whether it is a mark drawn before the name, rather than in its place. */
  readonly besideName?: true;
}

/** An uploaded logo as the realm's store holds it: a PNG the server re-encoded. */
export interface MailStoredLogo {
  readonly png: Buffer;
  readonly width: number;
  readonly height: number;
}

/** What a mail's look is built from. */
export interface MailBrand {
  /** The service's display name, in the heading and as the logo's text alternative. */
  readonly name: string;
  /**
   * The logo: one an admin uploaded or QAuth's, carried in the mail, or one
   * served from the realm origin. Absent, the name stands in.
   */
  readonly logo?: MailBrandLogo | MailAttachedLogo;
  readonly colors: {
    /** Buttons and links. */
    readonly primary: string;
    /** The mail's background. */
    readonly background: string;
  };
  /** A short notice at the foot of every mail, as plain text. */
  readonly footer?: string;
}

/** The brand settings as a store holds them: any member may be missing or out of shape. */
export interface MailBrandSettings {
  readonly name?: unknown;
  /** A {@link MailStoredLogo}, or a {@link MailBrandLogo}. */
  readonly logo?: unknown;
  readonly colors?: {
    readonly primary?: unknown;
    readonly background?: unknown;
  };
  readonly footer?: unknown;
}

/**
 * The look of a realm that set no brand: QAuth's name and logo, in QAuth's
 * design system (`templates/theme.ts`).
 */
export const DEFAULT_MAIL_BRAND: MailBrand = Object.freeze({
  name: 'QAuth',
  logo: Object.freeze({
    image: QAUTH_MAIL_LOGO_IMAGE,
    ...QAUTH_MAIL_LOGO_SIZE,
    besideName: true,
  }),
  colors: Object.freeze({
    primary: MAIL_COLORS.primary,
    background: MAIL_COLORS.muted,
  }),
});

/** Whether `logo` is carried in the mail rather than served from the realm origin. */
export function isAttachedLogo(
  logo: MailBrandLogo | MailAttachedLogo
): logo is MailAttachedLogo {
  return 'image' in logo;
}

/** The images a mail of `brand` carries, for the message's inline parts. */
export function mailImagesOf(brand: MailBrand): readonly EmailInlineImage[] {
  return brand.logo !== undefined && isAttachedLogo(brand.logo)
    ? [brand.logo.image]
    : [];
}

/**
 * The longest service name: the bound of the realm's sender name
 * (`mail.fromName`), which names the mail of a realm whose brand has no
 * English name, so no sender name falls back to QAuth's.
 */
const NAME_MAX_LENGTH = 100;
/** The longest footer notice. */
const FOOTER_MAX_LENGTH = 280;
/** The longest logo path. */
const LOGO_PATH_MAX_LENGTH = 512;
/** The largest logo side, in pixels. */
const LOGO_MAX_SIDE = 2048;
/** The largest stored logo, in bytes: the store's own bound. */
const LOGO_MAX_BYTES = 1_048_576;
/** The box an uploaded logo is drawn in, in CSS pixels. */
const LOGO_BOX = Object.freeze({ width: 200, height: 48 });
/** The first eight bytes of every PNG. */
const PNG_SIGNATURE = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
]);

/** A colour as the brand screen stores it: `#` and six lower-case hex digits. */
const HEX_COLOR = /^#[0-9a-f]{6}$/;

/**
 * An absolute path with no authority, query, fragment, backslash, dot segment
 * or percent escape: `//host`, `/\host` and `/%2e%2e/` cannot leave the realm
 * origin's path space or reach another host once joined to the issuer.
 */
const SAME_ORIGIN_PATH = /^\/(?!\/)[A-Za-z0-9._~\-/]*$/;

/** C0 and C1 controls, and the bidirectional overrides and isolates (ADR-019 Decision 6). */
// eslint-disable-next-line no-control-regex
const UNSAFE_TEXT = /[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩]/g;

/** Plain text with its controls removed and its spaces collapsed, or `undefined` when nothing is left. */
function safeText(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const text = value.replace(UNSAFE_TEXT, ' ').replace(/\s+/g, ' ').trim();
  if (text.length === 0 || text.length > maxLength) return undefined;
  return text;
}

function safeColor(value: unknown, fallback: string): string {
  return typeof value === 'string' && HEX_COLOR.test(value) ? value : fallback;
}

function safeSide(value: unknown): number | undefined {
  return typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= 1 &&
    value <= LOGO_MAX_SIDE
    ? value
    : undefined;
}

/** Whether `path` is a path on the realm origin that a mail may name. */
export function isSameOriginPath(path: unknown): path is string {
  return (
    typeof path === 'string' &&
    path.length <= LOGO_PATH_MAX_LENGTH &&
    SAME_ORIGIN_PATH.test(path) &&
    !path.split('/').some((segment) => segment === '.' || segment === '..')
  );
}

/**
 * An uploaded logo as the mail carries it, drawn within {@link LOGO_BOX} in its
 * own proportions and never larger than it is.
 */
function attachedLogo(
  png: Buffer,
  width: number,
  height: number
): MailAttachedLogo {
  const scale = Math.min(1, LOGO_BOX.width / width, LOGO_BOX.height / height);
  return Object.freeze({
    image: Object.freeze({
      contentId: 'brand-logo@qauth.mail',
      filename: 'logo.png',
      contentType: 'image/png',
      content: png,
    }),
    width: Math.max(1, Math.round(width * scale)),
    height: Math.max(1, Math.round(height * scale)),
  });
}

function isStoredPng(value: unknown): value is Buffer {
  return (
    Buffer.isBuffer(value) &&
    value.length <= LOGO_MAX_BYTES &&
    value.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE)
  );
}

function safeLogo(
  value: unknown
): MailBrandLogo | MailAttachedLogo | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { path, png, width, height } = value as Record<string, unknown>;
  const w = safeSide(width);
  const h = safeSide(height);
  if (w === undefined || h === undefined) return undefined;
  if (isStoredPng(png)) return attachedLogo(png, w, h);
  if (!isSameOriginPath(path)) return undefined;
  return Object.freeze({ path, width: w, height: h });
}

/**
 * The colour of buttons and links: a button's label and the mail's card are
 * always the design system's, while an admin's primary was checked against
 * the brand's own background. One that cannot be read there falls back.
 */
function safePrimary(value: unknown): string {
  const primary = safeColor(value, DEFAULT_MAIL_BRAND.colors.primary);
  const readable = [MAIL_COLORS.primaryForeground, MAIL_COLORS.card].every(
    (other) => brandContrastRatio(primary, other) >= BRAND_MIN_CONTRAST
  );
  return readable ? primary : DEFAULT_MAIL_BRAND.colors.primary;
}

/**
 * The brand a realm's mail is rendered with: each member of `settings` that is
 * in shape, and the default for every other. Never throws.
 */
export function resolveMailBrand(
  settings?: MailBrandSettings | null
): MailBrand {
  if (settings === undefined || settings === null) return DEFAULT_MAIL_BRAND;
  const name =
    safeText(settings.name, NAME_MAX_LENGTH) ?? DEFAULT_MAIL_BRAND.name;
  // QAuth's logo goes with QAuth's name only: a realm named otherwise, with
  // no logo of its own in shape, shows its name.
  const logo =
    safeLogo(settings.logo) ??
    (name === DEFAULT_MAIL_BRAND.name ? DEFAULT_MAIL_BRAND.logo : undefined);
  const footer = safeText(settings.footer, FOOTER_MAX_LENGTH);
  return Object.freeze({
    name,
    ...(logo === undefined ? {} : { logo }),
    colors: Object.freeze({
      primary: safePrimary(settings.colors?.primary),
      background: safeColor(
        settings.colors?.background,
        DEFAULT_MAIL_BRAND.colors.background
      ),
    }),
    ...(footer === undefined ? {} : { footer }),
  });
}

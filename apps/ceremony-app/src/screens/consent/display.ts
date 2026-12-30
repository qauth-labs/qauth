/**
 * How the screens that name a client show what the step read says about it
 * (ADR-019 Decision 6, "Display rules"). The read carries typed data from the
 * auth server's own records, and the contract already bars markup, control,
 * format and private-use characters from every display string. These helpers
 * hold the screen to the same rules whatever the read holds, so a value that
 * breaks them still shows as plain text and never as something else.
 */

/**
 * The characters a display value may not show as they are: controls, format
 * characters (the bidirectional overrides and isolates, zero-width joiners),
 * private-use and unassigned code points, and the line and paragraph
 * separators.
 */
const NOT_SHOWN_AS_IS = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/gu;

/**
 * `value` as plain text: each character it may not show as it is is written
 * out as `\u{XXXX}`, so a bidirectional override cannot reorder the line and a
 * zero-width character cannot hide, and the reader sees that the value holds
 * one. React escapes markup when it renders the result as text.
 */
export function plainText(value: string): string {
  return value.replace(
    NOT_SHOWN_AS_IS,
    (character) =>
      `\\u{${(character.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}}`
  );
}

/** Printable ASCII: a host in this form is shown as it is. */
const ASCII_HOST = /^[\x21-\x7e]+$/;

/**
 * `host` in its ASCII form, the form a homograph cannot hide in: an
 * internationalized label as its `xn--` (punycode) label. The read already
 * carries it so; a host that is not ASCII is converted here, and one that is
 * not a host at all is shown as plain text.
 */
export function asciiHost(host: string): string {
  if (ASCII_HOST.test(host)) return host.toLowerCase();
  try {
    return new URL(`https://${host}`).hostname;
  } catch {
    return plainText(host);
  }
}

/** A host split for the screen: the labels before the registrable domain, and the domain. */
export interface HostParts {
  /** What comes before the registrable domain, its dot included (`app.`); empty when none. */
  readonly prefix: string;
  /** The registrable domain, which the screen highlights; empty when the host does not end in it. */
  readonly registrable: string;
}

/**
 * `host` split at its registrable domain, both in ASCII form. The domain is
 * highlighted only when it is the whole host or the host ends in `.` and the
 * domain: `evilexample.com` does not end in `example.com`, so nothing of it
 * is highlighted.
 */
export function hostParts(host: string, registrableDomain: string): HostParts {
  const shown = asciiHost(host);
  const domain = asciiHost(registrableDomain);
  if (shown === domain) return { prefix: '', registrable: shown };
  if (domain !== '' && shown.endsWith(`.${domain}`)) {
    return {
      prefix: shown.slice(0, shown.length - domain.length),
      registrable: domain,
    };
  }
  return { prefix: shown, registrable: '' };
}

/** The units a duration is said in, the largest first. */
const DURATION_UNITS: readonly (readonly [
  seconds: number,
  unit: 'day' | 'hour' | 'minute' | 'second',
])[] = [
  [86_400, 'day'],
  [3_600, 'hour'],
  [60, 'minute'],
  [1, 'second'],
];

/**
 * A whole number of seconds as the words of `locale`, naming every unit it
 * holds: `90000` is "1 day and 1 hour" in English. Each unit is formatted by
 * `Intl.NumberFormat` and the list by `Intl.ListFormat`, so the words are the
 * locale's own.
 */
export function durationText(
  seconds: number,
  locale: string,
  formatNumber: (value: number, options: Intl.NumberFormatOptions) => string
): string {
  let left = Math.max(0, Math.floor(seconds));
  const parts: string[] = [];
  for (const [size, unit] of DURATION_UNITS) {
    const count = Math.floor(left / size);
    left -= count * size;
    if (count > 0)
      parts.push(
        formatNumber(count, { style: 'unit', unit, unitDisplay: 'long' })
      );
  }
  if (parts.length === 0) {
    parts.push(
      formatNumber(0, { style: 'unit', unit: 'second', unitDisplay: 'long' })
    );
  }
  return new Intl.ListFormat(locale, {
    style: 'long',
    type: 'conjunction',
  }).format(parts);
}

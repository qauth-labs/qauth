import { hasUrlCredentials } from '@qauth-labs/realm-file';

import { isPublicAddress } from '../../cimd/public-address';
import { SECRET_MASK } from './export-model';
import { elementOf, type ReportLine } from './report';

/** Reading the values of an export (#1337): which are secrets, and which may be shown. */

/** A URL with a user name or a password within a text: `://`, then an `@` before the authority ends. */
const CREDENTIALS_IN_TEXT = /:\/\/[^/?#\s]*@/;

/** A shorter secret is looked for as the whole text alone: too many names hold `web`. */
const MIN_LENGTH_IN_TEXT = 8;

/** Whether `text` is, or holds, a URL with a user name or a password. */
export const holdsCredentials = (text: string): boolean =>
  hasUrlCredentials(text) || CREDENTIALS_IN_TEXT.test(text);

/** Whether `text` holds one of `secrets`. */
export const holdsOneOf = (text: string, secrets: readonly string[]): boolean =>
  secrets.some(
    (secret) =>
      text === secret ||
      (secret.length >= MIN_LENGTH_IN_TEXT && text.includes(secret))
  );

/** Whether `text` holds one of `secrets`, or a URL with a user name or a password: what no output shows. */
export const holdsSecret = (
  text: string,
  secrets: readonly string[]
): boolean => holdsCredentials(text) || holdsOneOf(text, secrets);

/** What a line says of a text that {@link holdsSecret}. */
export const HOLDS_SECRET =
  'It holds a secret, or a URL with a user name or a password, so it stays in the export.';

/** The element `name` of the list `member`, or its place in the list, from 0, when no output may show its name. */
export const elementNamed = (
  member: string,
  name: string,
  index: number,
  secrets: readonly string[]
): string =>
  holdsSecret(name, secrets) ? `${member}[${index}]` : elementOf(member, name);

/** `text`, at most `max` UTF-16 units long, with no character cut in half. */
export const cut = (text: string, max: number): string =>
  text.slice(0, max).replace(/[\uD800-\uDBFF]$/, '');

/** Every text within `value`, at any depth. */
export function textsOf(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  return typeof value === 'object' && value !== null
    ? Object.values(value).flatMap(textsOf)
    : [];
}

/** `line` without its value when that holds one of `secrets`. */
export const withholding =
  (secrets: readonly string[]) =>
  (line: ReportLine): ReportLine => {
    const { value, ...rest } = line;
    return typeof value === 'string' && holdsSecret(value, secrets)
      ? rest
      : line;
  };

/** The values among `values` that are secrets in clear. */
export const clearSecrets = (
  values: readonly (string | null | undefined)[]
): string[] =>
  values.filter((value): value is string => secretState(value) === 'clear');

/** `value` unless it is missing or blank. */
export function filled(value: string | null | undefined): string | undefined {
  return value === null || value === undefined || value.trim() === ''
    ? undefined
    : value;
}

/** Whether QAuth calls `host`, by the look of it, only when the deployment allows it. */
export function needsAllowedHost(host: string): boolean {
  const name = host
    .toLowerCase()
    .replace(/\.$/, '')
    .replace(/^\[(.*)\]$/, '$1');
  if (name === 'localhost' || name.endsWith('.localhost')) return true;
  // A name is resolved, and its addresses checked, when QAuth connects.
  return (
    (/^[\d.]+$/.test(name) || name.includes(':')) && !isPublicAddress(name)
  );
}

/** What a member that holds a secret holds: nothing, Keycloak's mask, a reference to its vault, or the secret. */
export type SecretState = 'absent' | 'masked' | 'vault' | 'clear';

/** A reference to Keycloak's vault, `${vault.name}`, which an export keeps as it is. */
const VAULT_REFERENCE = /^\$\{vault\..+\}$/;

export function secretState(value: string | null | undefined): SecretState {
  if (value === null || value === undefined || value === '') return 'absent';
  if (value === SECRET_MASK) return 'masked';
  return VAULT_REFERENCE.test(value) ? 'vault' : 'clear';
}

/** Where a secret is, in words that go in the report. */
export const SECRET_PLACE: Readonly<Record<SecretState, string>> =
  Object.freeze({
    absent: 'The export holds none.',
    masked: 'The export masks it.',
    vault: 'It is in Keycloak’s vault.',
    clear: 'It stays in the export.',
  });

/** The longest value one line of an approval shows (`DISPLAY_LIMITS.value` in the auth server). */
const APPROVAL_LINE_MAX = 1000;

/**
 * Whether one line of an approval shows `text` whole. The server refuses an
 * import with a line that does not (`fitsLine` in `apps/auth-server`,
 * `admin/clients/approval-lines.ts`), and this is its rule: a character
 * outside printable ASCII counts as the longest escape it may be shown as.
 */
export function fitsApprovalLine(text: string): boolean {
  let length = 0;
  for (const character of text) {
    if (character === '\\') length += 2;
    else length += /^[ -~]$/.test(character) ? 1 : 10;
  }
  return length <= APPROVAL_LINE_MAX;
}

/** The members of `entry` that no line of an approval shows whole, for which the server refuses an import. */
export const tooLongToApprove = <Entry extends object>(
  entry: Entry
): (keyof Entry)[] =>
  (Object.keys(entry) as (keyof Entry & string)[]).filter(
    (member) => !fitsApprovalLine(`${member}: ${JSON.stringify(entry[member])}`)
  );

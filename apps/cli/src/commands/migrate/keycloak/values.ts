import { hasUrlCredentials } from '@qauth-labs/realm-file';

import { SECRET_MASK } from './export-model';

/** Reading the values of an export (#1337): which may be shown, and which are secrets. */

/** `value`, or `undefined` when it is a URL with a user name or a password, which the report never shows. */
export const shown = <T extends string | number | boolean>(value: T): T | undefined =>
  typeof value === 'string' && hasUrlCredentials(value) ? undefined : value;

/** `value` unless it is missing or blank. */
export function filled(value: string | null | undefined): string | undefined {
  return value === null || value === undefined || value.trim() === '' ? undefined : value;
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
export const SECRET_PLACE: Readonly<Record<SecretState, string>> = Object.freeze({
  absent: 'The export holds none.',
  masked: 'The export masks it.',
  vault: 'It is in Keycloak’s vault.',
  clear: 'It stays in the export.',
});

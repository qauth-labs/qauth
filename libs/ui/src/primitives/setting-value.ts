import { type Translator } from '../i18n/translator';
import { isSecretSet } from './secret-value';

/**
 * How the admin components show a setting's value and tell two apart (#678). Internal to the
 * library: `SettingRow` and `DiffBeforeSave` use it, so a value reads the same in both.
 */

/** "Set" or "Not set", for a secret: never its value. */
export function secretText(t: Translator['t'], value: unknown): string {
  return isSecretSet(value) ? t('ui.secret-value.set') : t('ui.secret-value.not-set');
}

/** `value` as JSON with each object's keys in order, so `{a, b}` and `{b, a}` compare equal. */
function canonical(value: unknown): string {
  return (
    JSON.stringify(value ?? null, (_key, member: unknown) =>
      member !== null && typeof member === 'object' && !Array.isArray(member)
        ? Object.fromEntries(
            Object.entries(member as Record<string, unknown>).sort(([a], [b]) =>
              a < b ? -1 : a > b ? 1 : 0
            )
          )
        : member
    ) ?? 'null'
  );
}

/** Whether two values of a setting are the same value. `undefined` reads as `null`. */
export function sameSettingValue(a: unknown, b: unknown): boolean {
  return canonical(a) === canonical(b);
}

/**
 * A setting's value as text: on or off for a boolean, "None" for no value or an empty list, a
 * list's items joined, an object as JSON. A secret is "Set" or "Not set", whatever is passed.
 */
export function formatSettingValue(t: Translator['t'], value: unknown, secret = false): string {
  if (secret) return secretText(t, value);
  if (value === null || value === undefined || value === '') return t('ui.setting-value.none');
  if (typeof value === 'boolean')
    return value ? t('ui.setting-value.on') : t('ui.setting-value.off');
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'bigint') return String(value);
  if (Array.isArray(value)) {
    return value.length === 0
      ? t('ui.setting-value.none')
      : value.map((item) => formatSettingValue(t, item)).join(', ');
  }
  return canonical(value);
}

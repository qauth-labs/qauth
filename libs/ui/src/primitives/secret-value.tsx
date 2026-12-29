import { useTranslator } from '../i18n/context';
import { cn } from '../lib/utils';

/**
 * Whether a secret holds a value. The admin API answers a secret as `set` or `not set`, never its
 * value (#589); anything else a caller passes is read the same way: empty, `null`, `false` and
 * `not set` are not set, every other value is.
 */
export function isSecretSet(value: unknown): boolean {
  if (value === null || value === undefined || value === false || value === '')
    return false;
  return value !== 'not set';
}

export interface SecretValueProps {
  /** The secret, or the admin API's `set` / `not set`. Only whether it is set is shown. */
  value: unknown;
  className?: string;
}

/**
 * A secret, masked: "Set" or "Not set", never the value (ADR-020 §5; #678). Every admin component
 * that may show a secret (`SettingRow`, `DiffBeforeSave`, `KeyValueList`, `DataTable`) renders it
 * through this, so a secret handed to one of them by mistake never reaches the page.
 *
 * **Role:** none; it is text.
 *
 * **Keyboard:** none.
 *
 * **States:** set; not set.
 */
export function SecretValue({ value, className }: SecretValueProps) {
  const { t } = useTranslator();
  const set = isSecretSet(value);
  return (
    <span
      data-secret={set ? 'set' : 'not-set'}
      className={cn('italic', className)}
    >
      {set ? t('ui.secret-value.set') : t('ui.secret-value.not-set')}
    </span>
  );
}

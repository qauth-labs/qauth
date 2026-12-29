import { type ReactNode, useId } from 'react';

import { useTranslator } from '../i18n/context';
import { safeHref } from '../lib/href';
import { cn } from '../lib/utils';
import { Label } from './label';
import { Link } from './link';
import {
  formatSettingValue,
  isSetDirection,
  sameSettingValue,
  secretText,
} from './setting-value';

/**
 * What a screen knows of a setting: the settings metadata the admin API generates from its schema
 * (`@qauth-labs/shared-admin-settings`, #589). Plain data, so `libs/ui` depends on no workspace
 * library; a `RealmPolicySetting` is one.
 */
export interface SettingMetadata {
  /** The dotted path of the setting, such as `password.minLength`. */
  readonly path: string;
  /** What the setting does, in one sentence. */
  readonly summary: string;
  /** The page of docs.qauth.dev that explains it. */
  readonly docs: string;
  /** QAuth's default: what a value is marked as differing from. A secret has none. */
  readonly default: unknown;
  /** A secret is write-only: only whether it is set is shown. */
  readonly secret: boolean;
  /**
   * Which way is stricter, as the metadata says. A `subset-is-stricter` or `superset-is-stricter`
   * setting holds a set, so a list in another order is still the default.
   */
  readonly direction?: string;
}

/** What the row hands its control, so the label names it and the explanation describes it. */
export interface SettingControlProps {
  readonly id: string;
  readonly 'aria-describedby': string;
}

export interface SettingRowProps {
  /** The setting's metadata. */
  setting: SettingMetadata;
  /** The setting's name, as the screen shows it. */
  label: string;
  /**
   * The value as stored. For a secret, only whether it is set is shown, and a secret's value
   * never needs to reach the page: the admin API answers `set` or `not set`.
   */
  value: unknown;
  /** The control that edits the setting, given the id the label names and its description. */
  control: (field: SettingControlProps) => ReactNode;
  /** The server's error for the value typed, under the control. */
  error?: string;
  className?: string;
}

/** A docs link the row may draw: an absolute `https` URL, so metadata can never inject a script. */
function docsHref(docs: string): string | undefined {
  return /^https:\/\//i.test(docs)
    ? safeHref(docs, { httpsOnly: true })
    : undefined;
}

/**
 * A default as its row says it: an item of a list that has a label of its own, such as a profile
 * field, by that label. As JSON it would fill the row; a change still shows every member
 * (`DiffBeforeSave`).
 */
function labelled(value: unknown): unknown {
  if (!Array.isArray(value)) return value;
  return value.map((item: unknown) =>
    typeof item === 'object' &&
    item !== null &&
    'label' in item &&
    typeof item.label === 'string'
      ? item.label
      : item
  );
}

/**
 * One setting on an admin screen (ADR-020 §5, criterion 2; #678): its label, its control, a
 * one-sentence explanation with a link to docs.qauth.dev, and a mark when the stored value differs
 * from the default, with the default beside it. A secret shows whether it is set, never its value
 * and never a default. The row takes the metadata as it is: it decides nothing about what a change
 * of the setting needs, which the admin API's preview says (`DiffBeforeSave`).
 *
 * **Role:** a `group` named by the label; the control is labelled by the label and described by
 * the explanation and the mark.
 *
 * **Keyboard:** Tab reaches the control, then the docs link.
 *
 * **States:** default value; not the default; secret, set or not set; invalid (an error). Focus,
 * disabled and loading belong to the control.
 */
export function SettingRow({
  setting,
  label,
  value,
  control,
  error,
  className,
}: SettingRowProps) {
  const { t } = useTranslator();
  const id = useId();
  const labelId = `${id}-label`;
  const summaryId = `${id}-summary`;
  const markId = `${id}-mark`;
  const errorId = `${id}-error`;
  const notDefault =
    !setting.secret &&
    !sameSettingValue(
      value,
      setting.default,
      isSetDirection(setting.direction)
    );
  const marked = setting.secret || notDefault;
  const href = docsHref(setting.docs);
  const describedBy = [
    summaryId,
    marked ? markId : null,
    error ? errorId : null,
  ]
    .filter(Boolean)
    .join(' ');
  return (
    <div
      role="group"
      aria-labelledby={labelId}
      data-setting={setting.path}
      data-not-default={notDefault ? '' : undefined}
      className={cn(
        'border-border flex flex-col gap-2 border-b py-4',
        className
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Label id={labelId} htmlFor={`${id}-control`}>
          {label}
        </Label>
        {marked ? (
          <span
            id={markId}
            className={cn(
              'rounded-control border px-2 py-0.5 text-xs font-medium',
              setting.secret
                ? 'border-border text-muted-foreground'
                : 'border-highlight text-highlight'
            )}
          >
            {setting.secret
              ? t('ui.setting-row.secret', { state: secretText(t, value) })
              : t('ui.setting-row.not-default')}
          </span>
        ) : null}
      </div>
      {control({ id: `${id}-control`, 'aria-describedby': describedBy })}
      <p id={summaryId} className="text-muted-foreground text-sm">
        {setting.summary}
        {notDefault ? (
          <>
            {' '}
            {t('ui.setting-row.default', {
              defaultValue: formatSettingValue(t, labelled(setting.default)),
            })}
          </>
        ) : null}
      </p>
      {href ? (
        <Link
          href={href}
          className="self-start text-sm"
          aria-label={t('ui.setting-row.docs-label', { setting: label })}
        >
          {t('ui.setting-row.docs')}
        </Link>
      ) : null}
      {error ? (
        <p id={errorId} className="text-destructive text-sm">
          {error}
        </p>
      ) : null}
    </div>
  );
}

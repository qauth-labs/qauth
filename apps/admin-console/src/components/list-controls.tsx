import type { SettingControlProps } from '@qauth-labs/ui';
import type { Translator } from '@qauth-labs/ui/i18n';
import { useId, useState } from 'react';

import { FIELD_CLASS, type PolicyCheck } from './realm-policy';

/**
 * THE LIST CONTROLS OF THE SIGN-IN AND SELF-REGISTRATION SCREENS (#696): a
 * set of choices, such as the sign-in methods a realm allows, and a list of
 * lines, such as the scopes dynamic registration grants or the CIMD domains.
 */

const CHECKBOX_CLASS = 'accent-primary mt-0.5 size-5 shrink-0';

/** Whether two lists hold the same entries, in any order. */
function sameEntries(a: readonly unknown[], b: readonly unknown[]): boolean {
  if (a.length !== b.length) return false;
  const left = [...a].map(String).sort();
  const right = [...b].map(String).sort();
  return left.every((entry, index) => entry === right[index]);
}

const listOf = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((entry): entry is string => typeof entry === 'string')
    : [];

/**
 * Some of a few choices: a checkbox for each, in the order given. The value is the ticked ones,
 * in that order.
 */
export function ChoicesControl({
  field,
  legend,
  value,
  onChange,
  options,
}: {
  readonly field: SettingControlProps;
  /** The name of the group, for a screen reader: the setting's label. */
  readonly legend: string;
  readonly value: unknown;
  readonly onChange: (value: string[]) => void;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
}) {
  const id = useId();
  const chosen = new Set(listOf(value));
  return (
    <fieldset
      id={field.id}
      aria-describedby={field['aria-describedby']}
      className="m-0 flex min-w-0 flex-col gap-2 border-0 p-0"
    >
      <legend className="sr-only">{legend}</legend>
      {options.map((option, index) => {
        const optionId = `${id}-${index}`;
        return (
          <div key={option.value} className="flex items-start gap-2">
            <input
              id={optionId}
              type="checkbox"
              value={option.value}
              checked={chosen.has(option.value)}
              onChange={(event) => {
                const next = new Set(chosen);
                if (event.target.checked) next.add(option.value);
                else next.delete(option.value);
                onChange(
                  options
                    .map((entry) => entry.value)
                    .filter((entry) => next.has(entry))
                );
              }}
              className={CHECKBOX_CLASS}
            />
            <label htmlFor={optionId} className="text-foreground text-sm">
              {option.label}
            </label>
          </div>
        );
      })}
    </fieldset>
  );
}

/**
 * A list of lines, one entry on each: the text as typed is kept while the admin types, and the
 * value is its non-empty lines, trimmed and passed through `normalise`. A list the editor puts
 * back (Reset, a save) replaces the text.
 */
export function LinesControl({
  field,
  value,
  onChange,
  normalise = (line) => line,
}: {
  readonly field: SettingControlProps;
  readonly value: unknown;
  readonly onChange: (value: string[]) => void;
  readonly normalise?: (line: string) => string;
}) {
  const entries = listOf(value);
  const joined = entries.join('\n');
  const parse = (lines: string) =>
    lines
      .split('\n')
      .map((line) => normalise(line.trim()))
      .filter((line) => line !== '');
  // The text as typed, and the list it was last in step with.
  const [draft, setDraft] = useState({ text: joined, list: joined });
  let text = draft.text;
  if (draft.list !== joined && !sameEntries(parse(draft.text), entries)) {
    // A list from outside the field (Reset, a save) replaces the text.
    text = joined;
    setDraft({ text: joined, list: joined });
  }
  return (
    <textarea
      {...field}
      rows={Math.min(Math.max(entries.length + 1, 3), 10)}
      spellCheck={false}
      autoComplete="off"
      value={text}
      onChange={(event) => {
        const next = parse(event.target.value);
        setDraft({ text: event.target.value, list: next.join('\n') });
        onChange(next);
      }}
      className={`${FIELD_CLASS} py-2 font-mono`}
    />
  );
}

/** A list of at most `max` entries, each matching `pattern`. */
export function linesCheck(
  t: Translator['t'],
  pattern: RegExp,
  max: number
): PolicyCheck {
  return (value) =>
    Array.isArray(value) &&
    value.length <= max &&
    value.every((entry) => typeof entry === 'string' && pattern.test(entry))
      ? undefined
      : t('admin.realm-settings.lines', { max });
}

/** At least one of the choices, each once. */
export function choicesCheck(
  t: Translator['t'],
  allowed: readonly string[]
): PolicyCheck {
  return (value) =>
    Array.isArray(value) &&
    value.length > 0 &&
    new Set(value).size === value.length &&
    value.every((entry) => allowed.includes(entry as string))
      ? undefined
      : t('admin.realm-settings.choose-one');
}

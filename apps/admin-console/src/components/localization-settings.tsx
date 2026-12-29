import { Button, type SettingControlProps } from '@qauth-labs/ui';
import {
  installedLocales,
  languageName,
  MESSAGE_KEYS,
  messageTags,
  SOURCE_CATALOG,
  type Translator,
  useTranslator,
} from '@qauth-labs/ui/i18n';
import { useId, useState } from 'react';

import {
  editableLocales,
  FIELD_CLASS,
  LocaleChoice,
  type PolicyCheck,
  PolicyForm,
  SettingsSection,
  usePolicyEditor,
} from './realm-policy';
import type { PolicyScreenProps } from './realm-settings';
import { RealmSettingRow } from './settings';

/**
 * THE LOCALIZATION SCREEN (#695, ADR-020 fork F): the realm's own text for
 * messages of its sign-in pages and account console, by locale and message
 * key (`localization.overrides`). The screen offers the keys of QAuth's
 * catalog an override may replace (`ceremony.`, `account.`, `ui.`, but not those a person judges
 * another party by), shows the
 * catalog's message beside each override, and checks that an override keeps
 * the message's placeholders (`{realm}`, `<account>`) before it is sent: the
 * page that shows it formats it as its own. Display data, so every change is
 * a write.
 */

/**
 * A message key an override may replace, as the admin API checks it: never one of the consent, sign-out,
 * approval or device confirmation screen, of who runs a connected app and what it may do, or of the
 * confirmation of a security change: QAuth's in every realm.
 */
export const OVERRIDE_KEY_PATTERN =
  /^(?!ceremony\.(?:consent|logout|approval|device\.confirm)(?:\.|$))(?!account\.(?:connected-apps\.(?:unverified(?:-named|-nameless)?|how|shared-hosting|declared-name|client-id|new-client|scopes?|remove)|action\.confirm|deletion|linked-sign-ins\.(?:what|remove|wallet\.remove)|passkeys\.remove|recovery-codes\.regenerate|security-log\.report|sessions\.everywhere|totp\.remove)(?:\.|$))(?!ui\.confirm-dialog(?:\.|$))(?:ceremony|account|ui)(?:\.[a-z0-9][a-z0-9-]*){1,8}$/;

/** The longest override. */
export const OVERRIDE_TEXT_MAX = 1000;

/** The most messages one locale overrides. */
export const OVERRIDE_MAX_MESSAGES = 1000;

/** The catalog's keys an override may replace, in the catalog's order. */
export const OVERRIDE_KEYS: readonly string[] = MESSAGE_KEYS.filter(
  (key) => key.length <= 128 && OVERRIDE_KEY_PATTERN.test(key)
);

const OVERRIDABLE: ReadonlySet<string> = new Set(OVERRIDE_KEYS);

/**
 * What no text of a page may hold, as the APIs that carry an override there refuse it (their
 * display rule): a control, format (bidirectional, zero-width), private or unassigned character, a
 * line or paragraph separator, and a Hangul filler, which shows as nothing.
 */
const FORBIDDEN_TEXT = /[\p{C}\p{Zl}\p{Zp}\u115F\u1160\u3164\uFFA0]/u;

/**
 * The arguments an ICU MessageFormat message names (`{realm}`, `{count, plural, …}`), at any
 * depth: the names a page formats it with. A quoted brace (`'{'`) is text.
 */
export function messageArguments(message: string): Set<string> {
  const names = new Set<string>();
  let index = 0;
  /** Read text up to the `}` that closes it (or the end), collecting each argument. */
  const text = (): void => {
    while (index < message.length) {
      const char = message[index];
      if (char === "'" && /[{}#|']/.test(message[index + 1] ?? '')) {
        // A quoted run: up to the next lone apostrophe.
        const end = message.indexOf("'", index + 1);
        index = end === -1 ? message.length : end + 1;
        continue;
      }
      if (char === '}') return;
      if (char === '{') {
        index += 1;
        argument();
        continue;
      }
      index += 1;
    }
  };
  /** Read an argument, after its `{`, through its `}`. */
  const argument = (): void => {
    const match = /^\s*([^\s,{}]+)\s*/.exec(message.slice(index));
    if (match !== null) {
      names.add(match[1] as string);
      index += match[0].length;
    }
    if (message[index] === ',') {
      // `name, type` or `name, type, style or branches`: each `{…}` branch is a message itself.
      while (index < message.length && message[index] !== '}') {
        if (message[index] === '{') {
          index += 1;
          text();
          index += 1;
        } else {
          index += 1;
        }
      }
    }
    if (message[index] === '}') index += 1;
  };
  text();
  return names;
}

/** What is wrong with one override of `key`, or `undefined`. */
export function overrideProblem(
  t: Translator['t'],
  key: string,
  value: unknown
): string | undefined {
  if (!OVERRIDABLE.has(key))
    return t('admin.localization.unknown-key', { key });
  if (typeof value !== 'string' || value.trim() === '')
    return t('admin.localization.empty');
  if (
    value.length > OVERRIDE_TEXT_MAX ||
    value !== value.trim() ||
    FORBIDDEN_TEXT.test(value)
  ) {
    return t('admin.localization.line', { max: OVERRIDE_TEXT_MAX });
  }
  const message = SOURCE_CATALOG[key as keyof typeof SOURCE_CATALOG].message;
  const tags = messageTags(message);
  const ownTags = messageTags(value);
  const catalog = messageArguments(message);
  const own = messageArguments(value);
  const missing = [
    ...[...catalog].filter((name) => !own.has(name)).map((name) => `{${name}}`),
    ...[...tags]
      .filter((name) => !ownTags.has(name))
      .map((name) => `<${name}>`),
  ];
  if (missing.length > 0) {
    return t('admin.localization.missing', {
      placeholders: missing.join(', '),
    });
  }
  const extra = [
    ...[...own].filter((name) => !catalog.has(name)).map((name) => `{${name}}`),
    ...[...ownTags]
      .filter((name) => !tags.has(name))
      .map((name) => `<${name}>`),
  ];
  if (extra.length > 0) {
    return t('admin.localization.extra', { placeholders: extra.join(', ') });
  }
  // Every tag left is the message's own: any other `<` or `>` is not text a page takes.
  if (!/^(?:[^<>]|<\/?[a-z][a-z0-9-]*>)*$/.test(value)) {
    return t('admin.localization.brackets');
  }
  return undefined;
}

type Overrides = Readonly<Record<string, Readonly<Record<string, string>>>>;

const overridesOf = (value: unknown): Overrides =>
  (typeof value === 'object' && value !== null ? value : {}) as Overrides;

/** Every override of every locale, checked: the first problem, or `undefined`. */
function overridesCheck(t: Translator['t']): PolicyCheck {
  return (value) => {
    for (const messages of Object.values(overridesOf(value))) {
      if (Object.keys(messages).length > OVERRIDE_MAX_MESSAGES) {
        return t('admin.localization.too-many', { max: OVERRIDE_MAX_MESSAGES });
      }
      for (const [key, text] of Object.entries(messages)) {
        if (overrideProblem(t, key, text) !== undefined)
          return t('admin.localization.invalid');
      }
    }
    return undefined;
  };
}

/** The localization screen. */
export function LocalizationScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'localization.overrides': t('admin.localization.overrides'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: { 'localization.overrides': overridesCheck(t) },
  });
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.localization.section')}
        body={t('admin.localization.section-body')}
      >
        <RealmSettingRow
          path="localization.overrides"
          label={labels['localization.overrides']}
          value={editor.saved('localization.overrides')}
          error={editor.errorOf('localization.overrides')}
          control={(field) => (
            <OverridesControl
              field={field}
              legend={labels['localization.overrides']}
              value={editor.value('localization.overrides')}
              onChange={(value) => editor.set('localization.overrides', value)}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * The overrides of one locale at a time: each with its key, the catalog's message and the
 * realm's text, which may be removed; and a key to add, from the catalog's keys.
 */
function OverridesControl({
  field,
  legend,
  value,
  onChange,
}: {
  readonly field: SettingControlProps;
  readonly legend: string;
  readonly value: unknown;
  readonly onChange: (value: Record<string, Record<string, string>>) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const overrides = overridesOf(value);
  const locales = editableLocales(installedLocales(), overrides);
  const [locale, setLocale] = useState(locales[0] ?? 'en');
  const [adding, setAdding] = useState('');
  const [addError, setAddError] = useState<string | undefined>();
  const messages = overrides[locale] ?? {};

  const write = (next: Record<string, string>) => {
    const result: Record<string, Record<string, string>> = { ...overrides };
    if (Object.keys(next).length === 0) delete result[locale];
    else result[locale] = next;
    onChange(result);
  };
  const add = () => {
    const key = adding.trim();
    if (!OVERRIDABLE.has(key)) {
      setAddError(t('admin.localization.unknown-key', { key }));
      return;
    }
    if (Object.hasOwn(messages, key)) {
      setAddError(t('admin.localization.already', { key }));
      return;
    }
    if (Object.keys(messages).length >= OVERRIDE_MAX_MESSAGES) {
      setAddError(
        t('admin.localization.too-many', { max: OVERRIDE_MAX_MESSAGES })
      );
      return;
    }
    setAddError(undefined);
    setAdding('');
    write({
      ...messages,
      [key]: SOURCE_CATALOG[key as keyof typeof SOURCE_CATALOG].message,
    });
  };

  return (
    <fieldset
      id={field.id}
      aria-describedby={field['aria-describedby']}
      className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0"
    >
      <legend className="sr-only">{legend}</legend>
      <LocaleChoice
        label={t('admin.realm-settings.language')}
        locales={locales}
        value={locale}
        onChange={setLocale}
        nameOf={languageName}
      />
      {Object.keys(messages).length === 0 ? (
        <p className="text-muted-foreground text-sm">
          {t('admin.localization.none')}
        </p>
      ) : (
        <ul className="flex flex-col gap-4">
          {Object.entries(messages).map(([key, text]) => {
            const problem = overrideProblem(t, key, text);
            const catalog = OVERRIDABLE.has(key)
              ? SOURCE_CATALOG[key as keyof typeof SOURCE_CATALOG].message
              : null;
            return (
              <li
                key={key}
                data-override={key}
                className="border-border flex flex-col gap-1.5 border-s-2 ps-3"
              >
                <label
                  htmlFor={`${id}-${key}`}
                  className="text-foreground text-sm font-medium"
                >
                  <code className="font-mono wrap-anywhere">{key}</code>
                </label>
                {catalog === null ? null : (
                  <p
                    id={`${id}-${key}-catalog`}
                    className="text-muted-foreground text-sm"
                  >
                    {t('admin.localization.catalog', { original: catalog })}
                  </p>
                )}
                <input
                  id={`${id}-${key}`}
                  type="text"
                  lang={locale}
                  maxLength={OVERRIDE_TEXT_MAX}
                  value={text}
                  aria-invalid={problem === undefined ? undefined : true}
                  aria-describedby={[
                    catalog === null ? null : `${id}-${key}-catalog`,
                    problem === undefined ? null : `${id}-${key}-problem`,
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  onChange={(event) =>
                    write({ ...messages, [key]: event.target.value })
                  }
                  className={FIELD_CLASS}
                />
                {problem === undefined ? null : (
                  <p
                    id={`${id}-${key}-problem`}
                    className="text-destructive text-sm"
                  >
                    {problem}
                  </p>
                )}
                <div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    aria-label={t('admin.localization.remove-label', { key })}
                    onClick={() => {
                      const next = { ...messages };
                      delete next[key];
                      write(next);
                    }}
                  >
                    {t('admin.localization.remove')}
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      <div className="flex flex-col gap-1.5">
        <label
          htmlFor={`${id}-add`}
          className="text-foreground text-sm font-medium"
        >
          {t('admin.localization.add-label')}
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <input
            id={`${id}-add`}
            type="text"
            list={`${id}-keys`}
            autoComplete="off"
            spellCheck={false}
            value={adding}
            aria-invalid={addError === undefined ? undefined : true}
            aria-describedby={
              addError === undefined ? undefined : `${id}-add-error`
            }
            onChange={(event) => {
              setAdding(event.target.value);
              setAddError(undefined);
            }}
            className={FIELD_CLASS}
          />
          <datalist id={`${id}-keys`}>
            {OVERRIDE_KEYS.filter((key) => !Object.hasOwn(messages, key)).map(
              (key) => (
                <option key={key} value={key} />
              )
            )}
          </datalist>
          <Button
            type="button"
            variant="outline"
            disabled={adding.trim() === ''}
            onClick={add}
          >
            {t('admin.localization.add')}
          </Button>
        </div>
        {addError === undefined ? null : (
          <p id={`${id}-add-error`} className="text-destructive text-sm">
            {addError}
          </p>
        )}
      </div>
    </fieldset>
  );
}

import {
  contrastRatio,
  parseHex,
  type SettingControlProps,
} from '@qauth-labs/ui';
import {
  installedLocales,
  languageName,
  type Translator,
  useTranslator,
} from '@qauth-labs/ui/i18n';
import { useId, useState } from 'react';

import type { BrandLogosView } from '../server/brand-logo';
import { BrandLogoSection } from './brand-logo';
import {
  BooleanControl,
  editableLocales,
  FIELD_CLASS,
  httpsLinkCheck,
  LocaleChoice,
  type PolicyCheck,
  PolicyForm,
  SelectControl,
  SettingsSection,
  TextControl,
  usePolicyEditor,
} from './realm-policy';
import type { PolicyScreenProps } from './realm-settings';
import { RealmSettingRow } from './settings';

/**
 * THE BRAND SCREEN (#695, ADR-020 fork C): the logos, colours, font, dark mode,
 * footer links and per-locale strings the realm's sign-in pages and mail take.
 * None of it changes who can sign in, what a token asserts or where a link
 * goes, so every change is a write: a policy saves once the diff is reviewed,
 * with no passkey, and a logo once it is uploaded or its removal confirmed
 * (`brand-logo.tsx`). A colour pair is set as a pair, and the screen measures
 * it as the admin API does: under 4.5:1 (WCAG 2.2 AA) it is refused before it
 * is sent.
 */

/** The contrast a brand colour pair must reach: WCAG 2.2 AA, SC 1.4.3. */
export const BRAND_MIN_CONTRAST = 4.5;

/** A brand colour: `#` and six lower-case hex digits, as the admin API stores one. */
const BRAND_COLOR = /^#[0-9a-f]{6}$/;

/**
 * The fonts a brand may pick: the Interaction API's safe list (`BRAND_FONTS` of
 * `@qauth-labs/shared-interaction-contract`), which the console may not import, by name.
 */
export const BRAND_FONT_NAMES: Readonly<Record<string, string>> = {
  inter: 'Inter',
  noto_sans: 'Noto Sans',
  atkinson_hyperlegible: 'Atkinson Hyperlegible',
  ibm_plex_sans: 'IBM Plex Sans',
  source_sans_3: 'Source Sans 3',
};

/** A colour pair: its primary and its background. */
interface ColorPair {
  readonly primary: string;
  readonly background: string;
}

const isPair = (value: unknown): value is ColorPair =>
  typeof value === 'object' &&
  value !== null &&
  typeof (value as ColorPair).primary === 'string' &&
  typeof (value as ColorPair).background === 'string';

/** The contrast of a pair, or `undefined` when either is no `#rrggbb` colour. */
export function pairContrast(pair: ColorPair): number | undefined {
  if (!BRAND_COLOR.test(pair.primary) || !BRAND_COLOR.test(pair.background))
    return undefined;
  const primary = parseHex(pair.primary);
  const background = parseHex(pair.background);
  return primary === null || background === null
    ? undefined
    : contrastRatio(primary, background);
}

/** A ratio as the screen shows it: cut, never rounded up, to two decimals, so 4.499 never reads 4.50. */
export const ratioText = (ratio: number) =>
  (Math.floor(ratio * 100) / 100).toFixed(2);

/** A colour pair, or `null`: two `#rrggbb` colours at least 4.5:1 apart. */
function pairCheck(t: Translator['t']): PolicyCheck {
  return (value) => {
    if (value === null) return undefined;
    const ratio = isPair(value) ? pairContrast(value) : undefined;
    if (ratio === undefined) return t('admin.brand.color-invalid');
    return ratio >= BRAND_MIN_CONTRAST
      ? undefined
      : t('admin.brand.contrast-low', {
          ratio: ratioText(ratio),
          min: BRAND_MIN_CONTRAST,
        });
  };
}

/** The brand strings of one locale. */
type BrandStrings = Partial<Record<'name' | 'title' | 'footer', string>>;

/** The longest of each brand string, as the Interaction API bounds them. */
const STRING_MAX = { name: 64, title: 120, footer: 280 } as const;

/** The brand strings: at most 32 locales, each string one line of text with no `<` or `>`. */
function stringsCheck(t: Translator['t']): PolicyCheck {
  return (value) => {
    if (typeof value !== 'object' || value === null)
      return t('admin.brand.strings-invalid');
    const entries = Object.values(value as Record<string, BrandStrings>);
    if (entries.length > 32) return t('admin.brand.strings-invalid');
    for (const strings of entries) {
      for (const member of ['name', 'title', 'footer'] as const) {
        const text = strings[member];
        if (text === undefined) continue;
        if (
          text.length === 0 ||
          text.length > STRING_MAX[member] ||
          text !== text.trim() ||
          /[<>\p{C}]/u.test(text)
        ) {
          return t('admin.brand.strings-invalid');
        }
      }
    }
    return undefined;
  };
}

/** The brand screen: the realm's policies, and its logos, which the admin API stores apart. */
export function BrandScreen({
  data,
  view,
  logos,
}: PolicyScreenProps & { readonly logos: BrandLogosView }) {
  const { t } = useTranslator();
  const labels = {
    'brand.colors.light': t('admin.brand.colors-light'),
    'brand.colors.dark': t('admin.brand.colors-dark'),
    'brand.font': t('admin.brand.font'),
    'brand.darkMode': t('admin.brand.dark-mode'),
    'brand.links.terms': t('admin.brand.link-terms'),
    'brand.links.privacy': t('admin.brand.link-privacy'),
    'brand.links.help': t('admin.brand.link-help'),
    'brand.strings': t('admin.brand.strings'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      'brand.colors.light': pairCheck(t),
      'brand.colors.dark': pairCheck(t),
      'brand.links.terms': httpsLinkCheck(t),
      'brand.links.privacy': httpsLinkCheck(t),
      'brand.links.help': httpsLinkCheck(t),
      'brand.strings': stringsCheck(t),
    },
  });
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      {/* The logo is no realm policy: it is uploaded and saved apart from the settings below. */}
      <BrandLogoSection
        csrf={view.csrf}
        realmId={data.realm.id}
        {...(view.selected.id === view.realm.id
          ? {}
          : { realmQuery: view.selected.id })}
        logos={logos}
      />
      <SettingsSection
        heading={t('admin.brand.colors-section')}
        body={t('admin.brand.colors-body')}
      >
        <RealmSettingRow
          path="brand.colors.light"
          label={labels['brand.colors.light']}
          value={editor.saved('brand.colors.light')}
          error={editor.errorOf('brand.colors.light')}
          control={(field) => (
            <ColorPairControl
              field={field}
              legend={labels['brand.colors.light']}
              value={editor.value('brand.colors.light')}
              onChange={(value) => editor.set('brand.colors.light', value)}
              fallback={{ primary: '#1d4ed8', background: '#ffffff' }}
            />
          )}
        />
        <RealmSettingRow
          path="brand.colors.dark"
          label={labels['brand.colors.dark']}
          value={editor.saved('brand.colors.dark')}
          error={editor.errorOf('brand.colors.dark')}
          control={(field) => (
            <ColorPairControl
              field={field}
              legend={labels['brand.colors.dark']}
              value={editor.value('brand.colors.dark')}
              onChange={(value) => editor.set('brand.colors.dark', value)}
              fallback={{ primary: '#93c5fd', background: '#0f172a' }}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection heading={t('admin.brand.type-section')}>
        <RealmSettingRow
          path="brand.font"
          label={labels['brand.font']}
          value={editor.saved('brand.font')}
          control={(field) => (
            <SelectControl
              field={field}
              value={editor.value('brand.font')}
              onChange={(value) => editor.set('brand.font', value)}
              options={[
                { value: 'system', label: t('admin.brand.font-system') },
                ...Object.entries(BRAND_FONT_NAMES).map(([value, label]) => ({
                  value,
                  label,
                })),
              ]}
            />
          )}
        />
        <RealmSettingRow
          path="brand.darkMode"
          label={labels['brand.darkMode']}
          value={editor.saved('brand.darkMode')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('brand.darkMode')}
              onChange={(value) => editor.set('brand.darkMode', value)}
              text={t('admin.brand.dark-mode-text')}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection heading={t('admin.brand.links-section')}>
        <RealmSettingRow
          path="brand.links.terms"
          label={labels['brand.links.terms']}
          value={editor.saved('brand.links.terms')}
          error={editor.errorOf('brand.links.terms')}
          control={(field) => (
            <TextControl
              field={field}
              type="url"
              nullable
              value={editor.value('brand.links.terms')}
              onChange={(value) => editor.set('brand.links.terms', value)}
            />
          )}
        />
        <RealmSettingRow
          path="brand.links.privacy"
          label={labels['brand.links.privacy']}
          value={editor.saved('brand.links.privacy')}
          error={editor.errorOf('brand.links.privacy')}
          control={(field) => (
            <TextControl
              field={field}
              type="url"
              nullable
              value={editor.value('brand.links.privacy')}
              onChange={(value) => editor.set('brand.links.privacy', value)}
            />
          )}
        />
        <RealmSettingRow
          path="brand.links.help"
          label={labels['brand.links.help']}
          value={editor.saved('brand.links.help')}
          error={editor.errorOf('brand.links.help')}
          control={(field) => (
            <TextControl
              field={field}
              type="url"
              nullable
              value={editor.value('brand.links.help')}
              onChange={(value) => editor.set('brand.links.help', value)}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection heading={t('admin.brand.strings-section')}>
        <RealmSettingRow
          path="brand.strings"
          label={labels['brand.strings']}
          value={editor.saved('brand.strings')}
          error={editor.errorOf('brand.strings')}
          control={(field) => (
            <BrandStringsControl
              field={field}
              legend={labels['brand.strings']}
              value={editor.value('brand.strings')}
              onChange={(value) => editor.set('brand.strings', value)}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * A colour pair or none: a checkbox that sets the realm's own colours, then the primary and the
 * background, each a native colour field, and their contrast, which must reach 4.5:1.
 */
function ColorPairControl({
  field,
  legend,
  value,
  onChange,
  fallback,
}: {
  readonly field: SettingControlProps;
  readonly legend: string;
  readonly value: unknown;
  readonly onChange: (value: ColorPair | null) => void;
  /** The pair the screen starts from when the realm takes its own colours. */
  readonly fallback: ColorPair;
}) {
  const { t } = useTranslator();
  const id = useId();
  const pair = isPair(value) ? value : null;
  const shown = pair ?? fallback;
  const ratio = pair === null ? undefined : pairContrast(pair);
  return (
    <fieldset
      id={field.id}
      aria-describedby={field['aria-describedby']}
      className="m-0 flex min-w-0 flex-col gap-3 border-0 p-0"
    >
      <legend className="sr-only">{legend}</legend>
      <div className="flex items-start gap-2">
        <input
          id={`${id}-own`}
          type="checkbox"
          checked={pair !== null}
          onChange={(event) => onChange(event.target.checked ? fallback : null)}
          className="accent-primary mt-0.5 size-5 shrink-0"
        />
        <label htmlFor={`${id}-own`} className="text-foreground text-sm">
          {t('admin.brand.colors-own')}
        </label>
      </div>
      <div className="flex flex-wrap gap-4">
        {(['primary', 'background'] as const).map((member) => (
          <div key={member} className="flex items-center gap-2">
            <input
              id={`${id}-${member}`}
              type="color"
              disabled={pair === null}
              value={shown[member]}
              onChange={(event) =>
                onChange({
                  ...shown,
                  [member]: event.target.value.toLowerCase(),
                })
              }
              className="rounded-control border-input h-10 w-14 border disabled:opacity-60"
            />
            <label
              htmlFor={`${id}-${member}`}
              className="text-foreground text-sm"
            >
              {member === 'primary'
                ? t('admin.brand.primary')
                : t('admin.brand.background')}{' '}
              <code className="font-mono" data-color={member}>
                {shown[member]}
              </code>
            </label>
          </div>
        ))}
      </div>
      {pair === null ? null : (
        <output
          data-contrast={ratio === undefined ? '' : ratioText(ratio)}
          className={
            ratio !== undefined && ratio >= BRAND_MIN_CONTRAST
              ? 'text-foreground text-sm'
              : 'text-destructive text-sm font-medium'
          }
        >
          {ratio === undefined
            ? t('admin.brand.color-invalid')
            : t('admin.brand.contrast', {
                ratio: ratioText(ratio),
                min: BRAND_MIN_CONTRAST,
              })}
        </output>
      )}
    </fieldset>
  );
}

/**
 * The brand strings of each locale: the service name, the sign-in heading and the footer notice.
 * The locale picker shows once there is more than one locale to edit; an empty field leaves
 * QAuth's own text, and a locale with none of the three is left out.
 */
function BrandStringsControl({
  field,
  legend,
  value,
  onChange,
}: {
  readonly field: SettingControlProps;
  readonly legend: string;
  readonly value: unknown;
  readonly onChange: (value: Record<string, BrandStrings>) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const record = (
    typeof value === 'object' && value !== null ? value : {}
  ) as Readonly<Record<string, BrandStrings>>;
  const locales = editableLocales(installedLocales(), record);
  const [locale, setLocale] = useState(locales[0] ?? 'en');
  const strings = record[locale] ?? {};
  const change = (member: keyof BrandStrings, text: string) => {
    const next: BrandStrings = { ...strings };
    if (text === '') delete next[member];
    else next[member] = text;
    const result: Record<string, BrandStrings> = { ...record };
    if (Object.keys(next).length === 0) delete result[locale];
    else result[locale] = next;
    onChange(result);
  };
  const fields = [
    { member: 'name', label: t('admin.brand.strings-name') },
    { member: 'title', label: t('admin.brand.strings-title') },
    { member: 'footer', label: t('admin.brand.strings-footer') },
  ] as const;
  return (
    <fieldset
      id={field.id}
      aria-describedby={field['aria-describedby']}
      className="m-0 flex min-w-0 flex-col gap-3 border-0 p-0"
    >
      <legend className="sr-only">{legend}</legend>
      <LocaleChoice
        label={t('admin.realm-settings.language')}
        locales={locales}
        value={locale}
        onChange={setLocale}
        nameOf={languageName}
      />
      {fields.map(({ member, label }) => (
        <div key={member} className="flex flex-col gap-1.5">
          <label
            htmlFor={`${id}-${member}`}
            className="text-foreground text-sm font-medium"
          >
            {label}
          </label>
          <input
            id={`${id}-${member}`}
            type="text"
            lang={locale}
            maxLength={STRING_MAX[member]}
            value={strings[member] ?? ''}
            onChange={(event) => change(member, event.target.value)}
            className={FIELD_CLASS}
          />
        </div>
      ))}
    </fieldset>
  );
}

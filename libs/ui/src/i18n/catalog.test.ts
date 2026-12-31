import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  checkCatalog,
  compareCatalogs,
  extractMessageKeys,
  missingKeys,
  unusedKeys,
} from '../testing/i18n-check';
import { SOURCE_CATALOG, SOURCE_LOCALE } from './catalog';
import { catalogOf, installedLocales } from './locales';

const WORKSPACE_ROOT = join(import.meta.dirname, '../../../..');

/** Where the code that renders catalog text lives: libs/ui and the apps built on it. */
const CONSUMERS = [
  'libs/ui/src',
  'apps/ceremony-app/src',
  'apps/account-console/src',
  'apps/admin-console/src',
];

describe('the English catalog, libs/ui/locales/en.json', () => {
  it('is valid ICU MessageFormat, with a description for translators under every key', () => {
    expect(checkCatalog(SOURCE_CATALOG)).toEqual([]);
  });

  it('holds every key the code of libs/ui uses, each as a literal', () => {
    const extraction = extractMessageKeys(
      [join(WORKSPACE_ROOT, 'libs/ui/src')],
      WORKSPACE_ROOT
    );
    expect(extraction.keys.length).toBeGreaterThan(0);
    expect(missingKeys(extraction, SOURCE_CATALOG)).toEqual([]);
    expect(extraction.dynamic).toEqual([]);
  });

  it('never says that an empty agent mode sets no limit: it permits no agent:* scope (#1811)', () => {
    const saying = Object.entries(SOURCE_CATALOG)
      .filter(([key, { message }]) => /agent/i.test(`${key} ${message}`))
      .filter(([, { message }]) =>
        /\bno (ceiling|limit)\b|\bunlimited\b/i.test(message)
      )
      .map(([key]) => key);
    expect(saying).toEqual([]);
  });

  it('reports the keys no code uses', () => {
    const extractions = CONSUMERS.map((directory) =>
      extractMessageKeys([join(WORKSPACE_ROOT, directory)], WORKSPACE_ROOT)
    );
    const unused = unusedKeys(SOURCE_CATALOG, extractions);
    // A report, not a failure: a key may wait for the screen that uses it.
    if (unused.length > 0) {
      console.warn(
        `Message keys no code uses (libs/ui/locales/en.json):\n  ${unused.join('\n  ')}`
      );
    }
    expect(unused.every((key) => Object.hasOwn(SOURCE_CATALOG, key))).toBe(
      true
    );
  });
});

describe('every installed translation', () => {
  const translations = installedLocales().filter(
    (locale) => locale !== SOURCE_LOCALE
  );

  it.each(translations.length > 0 ? translations : ['(none installed)'])(
    '%s',
    (locale) => {
      const catalog = catalogOf(locale);
      if (catalog === undefined) return;
      expect(checkCatalog(catalog)).toEqual([]);
      expect(compareCatalogs(SOURCE_CATALOG, catalog)).toEqual([]);
    }
  );
});

describe('the catalog check', () => {
  it('fails a message that is not ICU MessageFormat, or has no description', () => {
    expect(
      checkCatalog({
        'a.ok': { message: 'Hello {name}', description: 'A greeting.' },
        'a.unclosed': { message: 'Hello {name', description: 'x' },
        'a.no-other': { message: '{n, plural, one {#}}', description: 'x' },
        'a.no-description': { message: 'Hi', description: ' ' },
        'a.extra': { message: 'Hi', description: 'x', context: 'y' },
        'a.not-an-entry': 'Hi',
        NotAKey: { message: 'Hi', description: 'x' },
      })
    ).toEqual([
      expect.stringMatching(/^a\.unclosed: not valid ICU MessageFormat/),
      expect.stringMatching(/^a\.no-other: not valid ICU MessageFormat/),
      'a.no-description: needs a description for translators',
      'a.extra: unknown member context',
      'a.not-an-entry: an entry is { "message": "…", "description": "…" }',
      'NotAKey: a key is dot-separated kebab-case names, such as ceremony.error.title',
    ]);
  });

  it('fails a translation whose key or arguments differ from the English', () => {
    const source = {
      'a.copy': { message: 'Copy {label}', description: 'x' },
      'a.warn': {
        message: 'It is <strong>not</strong> shown',
        description: 'x',
      },
      'a.count': {
        message: '{n, plural, one {# code} other {# codes}}',
        description: 'x',
      },
    };
    expect(
      compareCatalogs(source, {
        'a.copy': { message: '{label} kopieren', description: 'x' },
        'a.warn': { message: 'Es wird nicht gezeigt', description: 'x' },
        'a.count': {
          message: '{count, plural, one {# Code} other {# Codes}}',
          description: 'x',
        },
        'a.new': { message: 'Neu', description: 'x' },
      })
    ).toEqual([
      'a.warn: takes nothing, the English takes <strong>',
      'a.count: takes {count, plural}, the English takes {n, plural}',
      'a.new: not a key of the English catalog',
    ]);
  });
});

describe('the extraction check', () => {
  it('fails a key the catalog lacks, and names where it is used', () => {
    const root = mkdtempSync(join(tmpdir(), 'qauth-i18n-extraction-'));
    try {
      mkdirSync(join(root, 'src/routes'), { recursive: true });
      mkdirSync(join(root, 'src/testing'), { recursive: true });
      writeFileSync(
        join(root, 'src/routes/page.tsx'),
        [
          "import { useTranslator } from '@qauth-labs/ui/i18n';",
          'export function Page({ which }: { which: string }) {',
          '  const { t, rich } = useTranslator();',
          "  const title = t('ceremony.title');",
          '  return (',
          '    <p title={title}>',
          "      {t('ceremony.not-in-the-catalog')}",
          "      {rich(`ui.error-page.trace-id`, { label: 'x', traceId: 'y', code: (c) => c })}",
          '      {t(which)}',
          '    </p>',
          '  );',
          '}',
        ].join('\n')
      );
      // Tests and test helpers are not page code.
      writeFileSync(
        join(root, 'src/routes/page.test.tsx'),
        "t('test.only-key');\n"
      );
      writeFileSync(
        join(root, 'src/testing/helper.ts'),
        "t('test.helper-key');\n"
      );

      const extraction = extractMessageKeys([join(root, 'src')], root);
      expect(extraction.keys.map((use) => use.key)).toEqual([
        'ceremony.title',
        'ceremony.not-in-the-catalog',
        'ui.error-page.trace-id',
      ]);
      expect(missingKeys(extraction, SOURCE_CATALOG)).toEqual([
        { key: 'ceremony.not-in-the-catalog', at: 'src/routes/page.tsx:7' },
      ]);
      expect(extraction.dynamic).toEqual([
        { key: 'which', at: 'src/routes/page.tsx:9' },
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

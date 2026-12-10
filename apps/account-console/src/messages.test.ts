import { join } from 'node:path';

import { SOURCE_CATALOG } from '@qauth-labs/ui/i18n';
import { extractMessageKeys, missingKeys } from '@qauth-labs/ui/i18n/testing';
import { describe, expect, it } from 'vitest';

/**
 * The extraction check of the account console (#574): every message key its code passes to
 * `t()` or `rich()` is in the catalog, `libs/ui/locales/en.json`, and is
 * written as a literal, so this check can read it.
 */
describe('the message keys of the account console', () => {
  const extraction = extractMessageKeys(
    [import.meta.dirname],
    join(import.meta.dirname, '../../..')
  );

  it('are each in the catalog', () => {
    expect(extraction.keys.length).toBeGreaterThan(0);
    expect(missingKeys(extraction, SOURCE_CATALOG)).toEqual([]);
  });

  it('are each a literal', () => {
    expect(extraction.dynamic).toEqual([]);
  });
});

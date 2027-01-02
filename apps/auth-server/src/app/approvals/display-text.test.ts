import { describe, expect, it } from 'vitest';

import { DISPLAY_LIMITS, quotedText, storedQuotedText } from './display-text';

/**
 * The text a requester wrote, as an approver is shown it (#1655, ADR-019
 * Decision 6). The display rules themselves are proved with the admin API's
 * renderer, in `admin/approvals/display.test.ts`.
 */

describe('quoted text (#1655)', () => {
  it('attributes the text to the requester, under the display rules and capped', () => {
    expect(quotedText('now\u202e\n')).toEqual({
      type: 'quote',
      source: 'requester',
      text: 'now\\u{202E}\\u{000A}',
    });
    const long = quotedText('x'.repeat(DISPLAY_LIMITS.reason + 1)).text;
    expect(long).toBe(`${'x'.repeat(DISPLAY_LIMITS.reason - 1)}…`);
    expect(Object.isFrozen(quotedText('x'))).toBe(true);
  });

  it('reads back what was stored, and nothing else', () => {
    const quote = quotedText('a \\ b');
    const stored: unknown = JSON.parse(JSON.stringify(quote));
    expect(storedQuotedText(stored)).toEqual(quote);
    expect(Object.isFrozen(storedQuotedText(stored))).toBe(true);
    for (const value of [
      null,
      undefined,
      'text',
      [quote],
      { ...quote, type: 'html' },
      { ...quote, source: 'server' },
      { ...quote, more: true },
      { ...quote, text: 7 },
      { ...quote, text: 'raw\u202e' },
      { ...quote, text: 'x'.repeat(DISPLAY_LIMITS.reason + 1) },
    ]) {
      expect(storedQuotedText(value)).toBeUndefined();
    }
  });
});

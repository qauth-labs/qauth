import { describe, expect, it } from 'vitest';

import {
  INSPECTED_TOKEN_MAX_LENGTH,
  SEARCH_QUERY_MAX_LENGTH,
  searchQueryOf,
  tokenOf,
} from './search-query';

const TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';

describe('the query the search sends (#607)', () => {
  it('sends a query trimmed', () => {
    expect(searchQueryOf('  reports  ')).toBe('reports');
  });

  it('sends none that is empty, too long or not a string', () => {
    expect(searchQueryOf('')).toBeUndefined();
    expect(searchQueryOf('   ')).toBeUndefined();
    expect(
      searchQueryOf('x'.repeat(SEARCH_QUERY_MAX_LENGTH + 1))
    ).toBeUndefined();
    expect(searchQueryOf(['a'])).toBeUndefined();
    expect(searchQueryOf(undefined)).toBeUndefined();
  });

  it('never sends a token, nor the start of one', () => {
    expect(searchQueryOf(TOKEN)).toBeUndefined();
    expect(searchQueryOf(`  ${TOKEN}`)).toBeUndefined();
    expect(searchQueryOf('eyJhbGci.')).toBeUndefined();
    // Without the dot after a JOSE header it is any other word.
    expect(searchQueryOf('eyJhbGci')).toBe('eyJhbGci');
  });
});

describe('the token the inspector sends (#607)', () => {
  it('sends a token trimmed, and none that is empty, too long or not a string', () => {
    expect(tokenOf(`  ${TOKEN}\n`)).toBe(TOKEN);
    expect(tokenOf('')).toBeUndefined();
    expect(tokenOf('x'.repeat(INSPECTED_TOKEN_MAX_LENGTH + 1))).toBeUndefined();
    expect(tokenOf(42)).toBeUndefined();
  });
});

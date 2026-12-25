import { describe, expect, it } from 'vitest';

import { composeIsRecentEnough } from './checkout';
import { onCi, takesSuite } from './config';

describe('takesSuite', () => {
  it('takes the suite on the first shard, and on a run with no shard', () => {
    expect([undefined, '', '1/1', '1/3'].map(takesSuite)).toEqual([true, true, true, true]);
    expect(['2/3', '3/3'].map(takesSuite)).toEqual([false, false]);
  });

  it.each(['0/3', '4/3', '1', 'one/three', '1/3/5'])('refuses %s', (shard) => {
    expect(() => takesSuite(shard)).toThrow(/QAUTH_INTEGRATION_SHARD must read/);
  });
});

describe('onCi', () => {
  it('reads CI as the integration config does', () => {
    expect([{ CI: 'true' }, { CI: '1' }].map(onCi)).toEqual([true, true]);
    expect([{}, { CI: '' }, { CI: '0' }, { CI: 'False' }].map(onCi)).toEqual([
      false,
      false,
      false,
      false,
    ]);
  });
});

describe('composeIsRecentEnough', () => {
  it('asks for 2.24.4, the first version with the `!reset` the overlay uses', () => {
    expect(['2.24.4', 'v2.25.0', '5.1.3\n'].map(composeIsRecentEnough)).toEqual([true, true, true]);
    expect(['2.24.3', '2.9.9', '1.29.2', 'dev'].map(composeIsRecentEnough)).toEqual([
      false,
      false,
      false,
      false,
    ]);
  });
});

import { describe, expect, it } from 'vitest';

import { itemsOfPages, topReleaseOfChangelog, wrongVersions } from './lib.mjs';

const items = (entries: Record<string, string>) =>
  new Map(Object.entries(entries));

const RELEASES = [
  { tag: 'v0.3.0', items: items({ 'key A': '0.1.0', 'key B': '0.3.0' }) },
  { tag: 'v0.1.0', items: items({}) },
  { tag: 'v0.2.0', items: items({ 'key A': '0.1.0' }) },
];

const check = (
  current: Record<string, string>,
  changelogTop: string | null = '0.3.0'
) =>
  wrongVersions({ current: items(current), releases: RELEASES, changelogTop });

describe('the since-versions check', () => {
  it('reads keys, removed keys and events, and no other table', () => {
    const configuration = [
      '| Key   | Role       | Default | Since | Description |',
      '| ----- | ---------- | ------- | ----- | ----------- |',
      '| `A_B` | deployment | unset   | 0.2.0 | One \\| two. |',
      '',
      '| Old name | Use instead | Deprecated since |',
      '| -------- | ----------- | ---------------- |',
      '| `OLD`    | `A_B`       | 0.1.0            |',
      '',
      '| Key    | Removed in | Instead |',
      '| ------ | ---------- | ------- |',
      '| `GONE` | 0.3.0      | Nothing |',
    ].join('\n');
    const events = [
      '- Identifier: `urn:qauth:event:user.x:v1-rc.0`',
      '- Category: `user` · Severity: `info` · Since: v0.2.1',
    ].join('\n');
    expect([...itemsOfPages({ configuration, events })]).toEqual([
      ['key A_B', '0.2.0'],
      ['removed key GONE', '0.3.0'],
      ['event urn:qauth:event:user.x:v1-rc.0', '0.2.1'],
    ]);
  });

  it('reads the topmost release of the changelog, a pre-release as its release', () => {
    expect(
      topReleaseOfChangelog(
        '## [Unreleased]\n\n## [0.4.0-rc.1] - x\n\n## [0.3.1] - y'
      )
    ).toBe('0.4.0');
    expect(topReleaseOfChangelog('## [Unreleased]\n')).toBeNull();
  });

  it('accepts the first release of each item and one next release', () => {
    expect(
      check({ 'key A': '0.1.0', 'key B': '0.3.0', 'key C': '0.4.0' })
    ).toEqual([]);
  });

  it('refuses a change that merged after the release it names was cut', () => {
    expect(check({ 'key C': '0.3.0' })).toEqual([
      'key C says 0.3.0: no release has it, so name the next one, after v0.3.0',
    ]);
  });

  it('refuses a version that never shipped', () => {
    expect(check({ 'key B': '0.2.12' })).toEqual([
      'key B says 0.2.12: the first release that has it is v0.3.0',
    ]);
    expect(check({ 'key A': '0.1.9' })).toEqual([
      'key A says 0.1.9: name the release it came with, v0.2.0 or older',
    ]);
  });

  it('refuses two next releases at once', () => {
    const [problem, ...rest] = check({ 'key C': '0.3.1', 'key D': '0.4.0' });
    expect(rest).toEqual([]);
    expect(problem).toContain('names 2 next releases (0.3.1, 0.4.0)');
    expect(problem).toContain('0.3.1  key C');
  });

  it('holds what is unreleased to the release being prepared', () => {
    expect(check({ 'key C': '0.4.0' }, '0.4.0')).toEqual([]);
    expect(check({ 'key C': '0.3.1' }, '0.4.0')).toEqual([
      'key C says 0.3.1: no release has it, and the next one is 0.4.0',
    ]);
  });
});

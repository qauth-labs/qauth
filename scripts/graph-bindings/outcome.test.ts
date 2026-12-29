/** What `graphs:replay -- --bound` makes of a flow's replay.json (#568). */
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { isReported } from './delurio.mts';
import { outcomeOf } from './outcome.mjs';

const STARTED = Date.parse('2026-12-28T12:00:00Z');

let folder: string;
beforeEach(() => {
  folder = mkdtempSync(join(tmpdir(), 'graph-outcome-'));
});
afterEach(() => rmSync(folder, { recursive: true, force: true }));

/** A report of walks that ended so, written a minute after the run started unless `at` says when. */
function report(statuses: readonly string[], at = STARTED + 60_000) {
  const walks = statuses.map((status, i) => ({
    id: `walk-${i}`,
    title: `walk ${i}`,
    status,
  }));
  write(JSON.stringify({ walks }), at);
}

function write(text: string, at = STARTED + 60_000) {
  mkdirSync(folder, { recursive: true });
  const file = join(folder, 'replay.json');
  writeFileSync(file, text);
  utimesSync(file, at / 1000, at / 1000);
}

describe('isReported', () => {
  it('is true once this run wrote the coverage report, the last file', () => {
    report(['pass']);
    expect(isReported(folder, STARTED)).toBe(false);
    const file = join(folder, 'coverage.json');
    writeFileSync(file, '{}');
    utimesSync(file, STARTED / 1000 + 1, STARTED / 1000 + 1);
    expect(isReported(folder, STARTED)).toBe(true);
    expect(isReported(folder, STARTED + 2000)).toBe(false);
  });
});

describe('outcomeOf', () => {
  it('takes a flow whose walks all matched', () => {
    report(['pass', 'pass']);
    expect(outcomeOf(folder, STARTED)).toEqual({
      ok: true,
      says: 'every walk made matched (2)',
    });
  });

  it('takes a flow with an end no walk goes to, and says how many there are', () => {
    report(['pass', 'not bound', 'not bound']);
    expect(outcomeOf(folder, STARTED)).toEqual({
      ok: true,
      says: 'every walk made matched (1); ends without a walk, for graphs-coverage to report: 2',
    });
  });

  it.each(['mismatch', 'error', 'not found', 'a word of a later version'])(
    'fails a flow with a walk that ended in "%s", and names it',
    (status) => {
      report(['pass', 'not bound', status]);
      expect(outcomeOf(folder, STARTED)).toEqual({
        ok: false,
        says: 'did not match: walk 2',
      });
    }
  );

  it('fails a flow with no walk made', () => {
    report(['not bound']);
    expect(outcomeOf(folder, STARTED)).toEqual({
      ok: false,
      says: 'no walk was made',
    });
  });

  it.each([['{"walks":[]}'], ['{}'], ['null']])(
    'fails a report with no walk: %s',
    (text) => {
      write(text);
      expect(outcomeOf(folder, STARTED)).toEqual({
        ok: false,
        says: 'its report has no walk',
      });
    }
  );

  it('fails a report that is cut off, or missing', () => {
    write('{"walks":[');
    expect(outcomeOf(folder, STARTED).ok).toBe(false);
    expect(outcomeOf(join(folder, 'none'), STARTED).ok).toBe(false);
  });

  it('does not take the report of an earlier run', () => {
    report(['pass'], STARTED - 1000);
    expect(outcomeOf(folder, STARTED)).toEqual({
      ok: false,
      says: 'this run wrote no report',
    });
  });
});

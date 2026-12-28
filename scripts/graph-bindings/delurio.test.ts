/** How the two replays start delurio (#568): a stand-in for it answers here, and nothing leaves this machine. */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { ENDED_AFTER_REPORTS, replay } from './delurio.mts';

const FULL =
  'delurio replay: the workspace has as many replays at work, or has started as many this hour, as it may';

let directory: string;
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'graph-delurio-'));
});
afterEach(() => rmSync(directory, { recursive: true, force: true }));

/** Replays with a delurio that ends each start as listed, the last one ever after; gives its starts too. */
async function replayed(ends: readonly { code: number; says?: string }[], patience = 60_000) {
  const starts = join(directory, 'starts');
  const file = join(directory, 'delurio.mjs');
  writeFileSync(starts, '');
  writeFileSync(
    file,
    `import { appendFileSync, readFileSync } from 'node:fs';
     const ends = ${JSON.stringify(ends)};
     const before = readFileSync(${JSON.stringify(starts)}, 'utf8').split('\\n').length - 1;
     appendFileSync(${JSON.stringify(starts)}, process.argv.slice(2).join(' ') + '\\n');
     const { code, says } = ends[Math.min(before, ends.length - 1)];
     if (says) console.error(says);
     process.exitCode = code;`
  );
  const code = await replay(['a.flow', '--out', 'x'], {
    command: [process.execPath, file],
    patience,
    every: 5,
  });
  return { code, starts: readFileSync(starts, 'utf8').trimEnd().split('\n') };
}

describe('replay', () => {
  it.each([0, 1, 2])('gives back the code %i, and asks once', async (code) => {
    expect(await replayed([{ code, says: 'delurio replay: some reason' }])).toEqual({
      code,
      starts: ['replay a.flow --out x'],
    });
  });

  it('asks again until the workspace has a place', async () => {
    const full = { code: 2, says: FULL };
    const { code, starts } = await replayed([full, full, { code: 0 }]);
    expect(code).toBe(0);
    expect(starts).toHaveLength(3);
  });

  it('fails as delurio does once it waited long enough', async () => {
    const { code, starts } = await replayed([{ code: 2, says: FULL }], 0);
    expect(code).toBe(2);
    expect(starts).toHaveLength(1);
  });

  describe('of a delurio that stays after its reports', () => {
    const stays = (reported: () => boolean) => {
      const file = join(directory, 'stays.mjs');
      writeFileSync(file, "process.on('SIGTERM', () => {}); setTimeout(() => {}, 3000);");
      return replay([], { command: [process.execPath, file], reported, grace: 50 });
    };

    it('ends it, and says so', async () => {
      expect(await stays(() => true)).toBe(ENDED_AFTER_REPORTS);
    });

    it('leaves it alone while a report is missing', async () => {
      expect(await stays(() => false)).toBe(0);
    });
  });
});

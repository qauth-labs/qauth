import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  a11yOf,
  type FlowGallery,
  type GalleryState,
  judge,
  problemsOf,
  readGallery,
  summaryOf,
} from './gallery.ts';
import { solidPng } from './png.ts';

/** The state gallery's report (#567), read from a gallery written here as delurio 0.31.0 writes one. */

let directory: string;
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'qauth-gallery-'));
});
afterEach(() => rmSync(directory, { recursive: true, force: true }));

const PICTURE = solidPng(4, 4, [255, 255, 255]);
const OTHER = solidPng(4, 4, [200, 200, 200]);
const TALLER = solidPng(4, 5, [255, 255, 255]);

const THEMES = ['light', 'dark'];
const WIDTHS = [360, 1280];
/** delurio's own words for what the binding asked. */
const MATRIX = {
  themes: THEMES.map((name) => ({ name })),
  widths: WIDTHS,
  fullPage: true,
};
const SHOTS = ['light-360', 'light-1280', 'dark-360', 'dark-1280'];

function put(folder: string, pictures: Record<string, Buffer>): void {
  for (const [name, picture] of Object.entries(pictures)) {
    mkdirSync(join(directory, folder, name, '..'), { recursive: true });
    writeFileSync(join(directory, folder, name), picture);
  }
}

/** Writes a gallery whose states are all captured, but for what `states` says of them. */
function write(
  states: Record<string, object>,
  pictures: Record<string, Buffer> = {}
): void {
  const captures = MATRIX.themes.flatMap(({ name: theme }) =>
    MATRIX.widths.map((width) => ({ theme, width, picture: 'sha256' }))
  );
  mkdirSync(join(directory, 'out'), { recursive: true });
  writeFileSync(
    join(directory, 'out/gallery.json'),
    JSON.stringify({
      schema: 'delurio-gallery/0',
      matrix: MATRIX,
      states: Object.entries(states).map(([state, more]) => ({
        state,
        status: 'captured',
        captures,
        findings: [],
        ...more,
      })),
    })
  );
  for (const state of Object.keys(states))
    for (const shot of SHOTS)
      put('out/captures', { [`${state}/${shot}.png`]: PICTURE });
  put('out/captures', pictures);
}

const read = (matched?: boolean, states: readonly string[] = ['idle']) =>
  readGallery(
    'a.flow',
    join(directory, 'out'),
    { states, themes: THEMES, widths: WIDTHS },
    matched === undefined
      ? undefined
      : { baseline: join(directory, 'baselines'), matched }
  );
const outcomes = ({ states }: FlowGallery) =>
  Object.fromEntries(
    states.map(({ state, captures }) => [
      state,
      Object.fromEntries(captures.map(({ name, outcome }) => [name, outcome])),
    ])
  );
const each = (outcome: string) =>
  Object.fromEntries(SHOTS.map((shot) => [shot, outcome]));

describe('readGallery', () => {
  it('has a capture of each state in each theme at each width', () => {
    write({ idle: {}, asking: {} });
    const gallery = read();
    expect(gallery.compared).toBe(false);
    expect(outcomes(gallery)).toEqual({
      idle: each('taken'),
      asking: each('taken'),
    });
    expect(problemsOf(gallery)).toEqual([]);
  });

  it('names the graph and the state no walk reached, and the one whose screen is another', () => {
    write({
      idle: {},
      asking: { status: 'not reached', captures: [] },
      revoked: { status: 'differs' },
    });
    expect(problemsOf(read())).toEqual([
      'a.flow: asking: not reached',
      'a.flow: revoked: differs',
    ]);
  });

  it.each([
    ['has an error', { theme: 'light', width: 360, error: 'too large' }],
    ['has no picture', { theme: 'light', width: 360 }],
    ['is left out', { theme: 'light', width: 1280, picture: 'sha256' }],
  ])('fails a capture that %s', (_label, capture) => {
    write({ idle: { captures: [capture] } });
    const { states } = read();
    expect(
      states[0]?.captures.find(({ name }) => name === 'light-360')
    ).toEqual({
      name: 'light-360',
      outcome: 'failed',
      error:
        'error' in capture ? capture.error : 'delurio left no picture of it',
    });
  });

  it('misses a state, a theme and a width that the graph and the binding have and the report has not', () => {
    write({
      idle: {
        captures: [{ theme: 'light', width: 1280, picture: 'sha256' }],
      },
    });
    const gallery = read(undefined, ['idle', 'asking']);
    expect(problemsOf(gallery)).toEqual([
      'a.flow: idle: light-360: delurio left no picture of it',
      'a.flow: idle: dark-360: delurio left no picture of it',
      'a.flow: idle: dark-1280: delurio left no picture of it',
      "a.flow: asking: not in delurio's report",
    ]);
    expect(judge(1, false, [gallery]).status).toBe(1);
  });

  it('takes no word about the accessibility scan for a clean page', () => {
    write({ idle: { findings: undefined } });
    expect(() => read()).toThrow('the accessibility scan of idle');
  });

  it('fails a capture whose picture is not in the folder', () => {
    write({ idle: {} });
    rmSync(join(directory, 'out/captures/idle/dark-360.png'));
    expect(problemsOf(read())).toEqual([
      'a.flow: idle: dark-360: delurio left no picture of it',
    ]);
  });

  it('tells the captures that changed or are new from the others', () => {
    write(
      { idle: {} },
      { 'idle/light-360.diff.png': OTHER, 'idle/dark-360.png': TALLER }
    );
    put('baselines', {
      'idle/light-360.png': PICTURE,
      'idle/light-1280.png': PICTURE,
      'idle/dark-360.png': PICTURE,
    });
    const gallery = read(false);
    expect(outcomes(gallery)).toEqual({
      idle: {
        'light-360': 'changed',
        'light-1280': 'as the baseline',
        'dark-360': 'changed',
        'dark-1280': 'new',
      },
    });
    expect(problemsOf(gallery)).toEqual([
      'a.flow: idle: light-360 is not its baseline any more',
      'a.flow: idle: dark-360 is not its baseline any more',
      'a.flow: idle: dark-1280 has no baseline',
    ]);
  });

  it('takes delurio’s word that every capture is its baseline', () => {
    write({ idle: {} }, { 'idle/light-360.diff.png': OTHER });
    expect(outcomes(read(true))).toEqual({ idle: each('as the baseline') });
  });

  it.each([
    ['no state', { matrix: MATRIX, states: [] }],
    [
      'a newer format',
      { schema: 'delurio-gallery/1', states: [{ state: 'idle', status: 'x' }] },
    ],
    [
      'a state that is a path',
      { matrix: MATRIX, states: [{ state: '../../x', status: 'captured' }] },
    ],
  ])('refuses a report with %s', (_label, report) => {
    write({ idle: {} });
    writeFileSync(join(directory, 'out/gallery.json'), JSON.stringify(report));
    expect(() => read()).toThrow();
  });
});

const captured = (state: string, more: Partial<GalleryState> = {}) => ({
  state,
  status: 'captured',
  captures: [],
  findings: [],
  ...more,
});
const changed = {
  captures: [{ name: 'dark-360', outcome: 'changed' as const }],
};
const missed = { status: 'not reached' };
const gallery = (
  compared: boolean,
  ...states: GalleryState[]
): FlowGallery => ({
  id: compared ? 'held.flow' : 'a.flow',
  compared,
  states,
});

describe('judge', () => {
  it.each([
    ['0 of a run held to baselines', 0, true, [captured('idle')], 0],
    [
      '1 of one with a capture that changed',
      1,
      true,
      [captured('idle', changed)],
      1,
    ],
    ['1 of one with nothing to show for it', 1, true, [captured('idle')], 1],
    ['1 of a run held to none', 1, false, [captured('idle')], 0],
    [
      '1 of one with a state that is not reached',
      1,
      false,
      [captured('idle', missed)],
      1,
    ],
    ['2', 2, false, [], 2],
    ['130', 130, true, [captured('idle')], 2],
  ])('makes of delurio’s %s', (_label, code, held, states, status) => {
    const verdict = judge(code, held, [gallery(held, ...states)]);
    expect(verdict.status).toBe(status);
    expect(verdict.problems.length > 0).toBe(status !== 0);
  });
});

describe('a11yOf', () => {
  it('has the findings under the graph id and the state, and none for a state that was not scanned', () => {
    const finding = { rule: 'color-contrast' };
    expect(
      a11yOf([
        gallery(
          false,
          captured('idle'),
          captured('revoked', { findings: [finding] }),
          captured('asking', missed)
        ),
      ])
    ).toEqual({ 'a.flow': { idle: [], revoked: [finding] } });
  });
});

describe('summaryOf', () => {
  const findings = [{ rule: 'color-contrast' }, { rule: 'label' }, 'other'];
  const galleries = [
    gallery(true, captured('idle'), captured('asking', changed)),
    gallery(false, captured('start', { findings }), captured('end', missed)),
  ];
  const summary = summaryOf(galleries, galleries.flatMap(problemsOf));

  it('counts the states, those that changed, and the accessibility findings', () => {
    expect(summary).toContain(
      '3 states of 4 captured, of 2 flows. Of the 2 states held to baselines, 1 changed and 0 had none. 3 accessibility findings.'
    );
    expect(summary).toContain('| held.flow | 2 | 2 | 1 | 0 |');
    expect(summary).toContain('| a.flow | 2 | 1 | not compared | 3 |');
  });

  it('names the graph and the state of what fails it and of each finding', () => {
    expect(summary).toContain('- a.flow: end: not reached');
    expect(summary).toContain(
      '- held.flow: asking: dark-360 is not its baseline any more'
    );
    expect(summary).toContain('- a.flow: start: color-contrast, label, a rule');
  });

  it('writes no word of the page as Markdown or HTML', () => {
    expect(summaryOf([], ['a: b: <img src=x> | [y](z)\n# w'])).toContain(
      '- a: b: \\<img src=x\\> \\| \\[y\\](z) # w'
    );
  });
});

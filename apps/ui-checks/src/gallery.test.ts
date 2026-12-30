import {
  globSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  a11yOf,
  addExpected,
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

const THEMES = ['light', 'dark'];
const WIDTHS = [360, 1280];
const SHOTS = ['light-360', 'light-1280', 'dark-360', 'dark-1280'];

/** A capture as delurio reports one that is its baseline. */
const shot = (theme: string, width: number, more: object = {}) => ({
  theme,
  width,
  file: `captures/idle/${theme}-${width}.png`,
  scan: { axe: '4.14.1', rules: 9, findings: [] },
  size: { width, height: 800 },
  thumb: `captures/idle/${theme}-${width}.thumb.png`,
  baseline: 'same',
  ...more,
});
const shots = (more: Record<string, object> = {}) =>
  THEMES.flatMap((theme) =>
    WIDTHS.map((width) => shot(theme, width, more[`${theme}-${width}`]))
  );

/** Writes a gallery whose states are all captured, but for what `states` says of them. */
function write(states: Record<string, object>): void {
  mkdirSync(directory, { recursive: true });
  writeFileSync(
    join(directory, 'gallery.json'),
    JSON.stringify({
      schema: 'delurio-gallery/0',
      states: Object.entries(states).map(([state, more]) => ({
        state,
        title: state,
        status: 'captured',
        captures: shots(),
        findings: [],
        ...more,
      })),
    })
  );
  for (const state of Object.keys(states)) {
    mkdirSync(join(directory, 'captures', state), { recursive: true });
    for (const name of SHOTS)
      writeFileSync(join(directory, 'captures', state, `${name}.png`), PICTURE);
  }
}

const read = (held = false, states: readonly string[] = ['idle']) =>
  readGallery(
    'a.flow',
    directory,
    { states, themes: THEMES, widths: WIDTHS },
    held
  );
const outcomes = ({ states }: FlowGallery) =>
  Object.fromEntries(
    states.map(({ state, captures }) => [
      state,
      Object.fromEntries(captures.map(({ name, outcome }) => [name, outcome])),
    ])
  );
const each = (outcome: string) =>
  Object.fromEntries(SHOTS.map((name) => [name, outcome]));

describe('readGallery', () => {
  it('has a capture of each state in each theme at each width', () => {
    // As a run that makes the baselines reports them: with no word of how they stand to one.
    const captures = shots().map((one) => ({ ...one, baseline: undefined }));
    write({ idle: { captures }, asking: { captures } });
    const gallery = read();
    expect(gallery.compared).toBe(false);
    expect(outcomes(gallery)).toEqual({
      idle: each('taken'),
      asking: each('taken'),
    });
    expect(problemsOf(gallery)).toEqual([]);
  });

  it('names the graph and the state no walk reached, and the one whose screen is another, and says why', () => {
    write({
      idle: {},
      asking: {
        status: 'not reached',
        why: 'its walk ended before it',
        captures: [],
      },
      revoked: { status: 'differs', why: 'done not found' },
    });
    expect(problemsOf(read())).toEqual([
      'a.flow: asking: not reached: its walk ended before it',
      'a.flow: revoked: differs: done not found',
    ]);
  });

  it.each([
    [
      'delurio could not take',
      { error: 'not captured: too large' },
      'not captured: too large',
    ],
    [
      'was not scanned',
      { scan: undefined },
      'delurio did not scan it for accessibility',
    ],
    [
      'is held to a baseline and does not say so',
      { baseline: undefined },
      'delurio does not say how it stands to its baseline',
    ],
  ])('fails a capture that %s', (_label, capture, why) => {
    write({
      idle: { status: 'error', captures: shots({ 'light-360': capture }) },
    });
    const gallery = read(true);
    expect(outcomes(gallery)).toEqual({
      idle: { ...each('as the baseline'), 'light-360': 'failed' },
    });
    expect(problemsOf(gallery)).toEqual([`a.flow: idle: light-360: ${why}`]);
  });

  it('takes no failed state for a captured one because no capture says why', () => {
    write({ idle: { status: 'error' } });
    expect(problemsOf(read())).toEqual(['a.flow: idle: error']);
  });

  it('misses a state, a theme and a width that the graph and the binding have and the report has not', () => {
    write({ idle: { captures: [shot('light', 1280)] } });
    const gallery = read(false, ['idle', 'asking']);
    expect(problemsOf(gallery)).toEqual([
      'a.flow: idle: light-360: delurio left no picture of it',
      'a.flow: idle: dark-360: delurio left no picture of it',
      'a.flow: idle: dark-1280: delurio left no picture of it',
      expect.stringMatching(
        /^a\.flow: asking: not in delurio's report: .*call/
      ),
    ]);
    expect(judge(1, ['a.flow'], [gallery]).status).toBe(1);
  });

  it('fails a capture whose picture is not in the folder', () => {
    write({ idle: {} });
    rmSync(join(directory, 'captures/idle/dark-360.png'));
    expect(problemsOf(read())).toEqual([
      'a.flow: idle: dark-360: delurio left no picture of it',
    ]);
  });

  it('tells the captures that changed or are new from the others, where they are held to baselines', () => {
    write({
      idle: {
        captures: shots({
          'light-360': { baseline: 'changed', changed: '12 pixels changed' },
          'dark-1280': { baseline: 'new' },
        }),
      },
    });
    const gallery = read(true);
    expect(outcomes(gallery)).toEqual({
      idle: {
        ...each('as the baseline'),
        'light-360': 'changed',
        'dark-1280': 'new',
      },
    });
    expect(problemsOf(gallery)).toEqual([
      'a.flow: idle: light-360 is not its baseline any more: 12 pixels changed',
      'a.flow: idle: dark-1280 has no baseline',
    ]);
  });

  it('holds nothing against a new capture of a flow that has no baselines', () => {
    write({
      idle: { captures: shots().map((one) => ({ ...one, baseline: 'new' })) },
    });
    const gallery = read(false);
    expect(outcomes(gallery)).toEqual({ idle: each('new') });
    expect(judge(1, ['a.flow'], [gallery])).toEqual({
      status: 0,
      problems: [],
    });
  });

  it.each([
    ['no state', { states: [] }],
    ['another format', { schema: 'delurio-gallery/1' }],
    ['no word about the accessibility scan', { findings: undefined }],
    ['a state that is a path', { state: '../../x' }],
  ])('refuses a report with %s', (_label, wrong) => {
    const state = {
      state: 'idle',
      status: 'captured',
      captures: shots(),
      findings: [],
      ...wrong,
    };
    writeFileSync(
      join(directory, 'gallery.json'),
      JSON.stringify({
        schema: 'delurio-gallery/0',
        states: [state],
        ...('state' in wrong || 'findings' in wrong ? {} : wrong),
      })
    );
    expect(() => read()).toThrow(/schema|states/);
  });
});

describe('addExpected', () => {
  it('puts the baseline beside each capture that changed, and beside no other', () => {
    const expected = solidPng(4, 4, [0, 0, 0]);
    const baselines = join(directory, 'baselines');
    mkdirSync(join(baselines, 'idle'), { recursive: true });
    for (const name of SHOTS)
      writeFileSync(join(baselines, 'idle', `${name}.png`), expected);
    write({
      idle: {
        captures: shots({
          'light-360': { baseline: 'changed' },
          'dark-1280': { baseline: 'new' },
        }),
      },
    });

    addExpected(read(true), directory, baselines);

    const captures = join(directory, 'captures/idle');
    expect(globSync('**/*.expected.png', { cwd: directory })).toEqual([
      'captures/idle/light-360.expected.png',
    ]);
    expect(readFileSync(join(captures, 'light-360.expected.png'))).toEqual(
      expected
    );
    expect(readFileSync(join(captures, 'light-360.png'))).toEqual(PICTURE);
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
const isNew = { captures: [{ name: 'dark-360', outcome: 'new' as const }] };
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
    [
      '1 of a run held to none, whose captures are new',
      1,
      false,
      [captured('idle', isNew)],
      0,
    ],
    [
      '1 of a run held to none, with nothing to show for it',
      1,
      false,
      [captured('idle')],
      1,
    ],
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
    const verdict = judge(code, ['a.flow'], [gallery(held, ...states)]);
    expect(verdict.status).toBe(status);
    expect(verdict.problems.length > 0).toBe(status !== 0);
  });

  it('names the flows of a run that left no gallery to read', () => {
    expect(judge(2, ['a.flow', 'b.flow'], []).problems).toEqual([
      'a.flow, b.flow: delurio could not take the gallery (exit 2); its output says of which, and why',
    ]);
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

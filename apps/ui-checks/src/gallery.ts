/**
 * What a state gallery of delurio found (#567): its report, `gallery.json`, read with the pictures
 * beside it, and the summary and the accessibility results made of it. Pure but for reading files.
 *
 * delurio writes no format of the report down yet, so this reads the keys its own command line reads
 * (0.31.0: each state's `status`, `captures` and `findings`). What the gallery must hold is the graph's and the
 * binding's to say, so a state, a theme or a width the report leaves out is missed. Whether the captures of a run
 * are their baselines is delurio's to say, by its exit code. Which of them are not is read from the files:
 * a baseline that is not there, a picture of what changed, or another size.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { z } from 'zod';

import type { Matrix } from './bindings.ts';

/** A name that is a folder or a file under the gallery's: never a path. */
const name = z.string().regex(/^[\w-][\w.-]*$/);

const gallerySchema = z.looseObject({
  schema: z.literal('delurio-gallery/0').optional(),
  states: z
    .array(
      z.looseObject({
        state: name,
        /** `captured`, or what kept the state from it, such as `not reached`. */
        status: z.string(),
        captures: z
          .array(
            z.looseObject({
              theme: name,
              width: z.int().positive(),
              /** The picture's digest; a capture that failed has an `error` instead. */
              picture: z.string().optional(),
              error: z.string().optional(),
            })
          )
          .default([]),
        /** The WCAG 2.2 AA rules the state breaks, as delurio reports them: an empty list for none. */
        findings: z.array(z.unknown()).optional(),
      })
    )
    .min(1),
});

export interface Capture {
  /** `<theme>-<width>`, which is its picture's name too. */
  readonly name: string;
  readonly outcome: 'as the baseline' | 'changed' | 'new' | 'failed' | 'taken';
  /** Why it failed. */
  readonly error?: string;
}

export interface GalleryState {
  readonly state: string;
  readonly status: string;
  readonly captures: readonly Capture[];
  readonly findings: readonly unknown[];
}

export interface FlowGallery {
  /** The graph's id. */
  readonly id: string;
  /** Whether its captures are held to baselines. */
  readonly compared: boolean;
  readonly states: readonly GalleryState[];
}

/** The width and height of a PNG, which its first chunk begins with. */
const sizeOf = (png: Buffer) => png.subarray(16, 24);

function outcomeOf(picture: string, baseline: string): Capture['outcome'] {
  if (!existsSync(baseline)) return 'new';
  // delurio draws what changed beside the capture, but for one of another size.
  if (existsSync(picture.replace(/\.png$/, '.diff.png'))) return 'changed';
  const [taken, held] = [readFileSync(picture), readFileSync(baseline)];
  return sizeOf(taken).equals(sizeOf(held)) ? 'as the baseline' : 'changed';
}

/** What a gallery was held to: the folder of its baselines, and whether delurio said every capture is its own. */
export interface Held {
  readonly baseline: string;
  readonly matched: boolean;
}

/**
 * Reads the gallery delurio wrote to `folder`, which must hold all of `matrix`: a capture the report
 * leaves out, or whose picture is not there, has failed, and a state it leaves out was not captured.
 * Throws where it does not say what the scan of a captured state found.
 */
export function readGallery(
  id: string,
  folder: string,
  matrix: Matrix,
  held?: Held
): FlowGallery {
  const { states: reported } = gallerySchema.parse(
    JSON.parse(readFileSync(join(folder, 'gallery.json'), 'utf8'))
  );
  const shots = matrix.themes.flatMap((theme) =>
    matrix.widths.map((width) => ({ theme, width }))
  );
  const states = [
    ...reported,
    ...matrix.states
      .filter((state) => !reported.some((one) => one.state === state))
      .map((state) => ({
        state,
        status: "not in delurio's report",
        captures: [],
        findings: [],
      })),
  ];
  const unscanned = states.find(
    ({ status, findings }) => status === 'captured' && findings === undefined
  );
  if (unscanned !== undefined)
    throw new Error(
      `it does not say what the accessibility scan of ${unscanned.state} found`
    );
  return {
    id,
    compared: held !== undefined,
    states: states.map(({ state, status, captures, findings = [] }) => ({
      state,
      status,
      findings,
      captures:
        status === 'captured'
          ? shots.map(({ theme, width }): Capture => {
              const shot = `${theme}-${width}`;
              const capture = captures.find(
                (one) => one.theme === theme && one.width === width
              );
              const file = join(state, `${shot}.png`);
              const picture = join(folder, 'captures', file);
              const error =
                capture?.error ??
                (capture?.picture === undefined || !existsSync(picture)
                  ? 'delurio left no picture of it'
                  : undefined);
              if (error !== undefined)
                return { name: shot, outcome: 'failed', error };
              if (held === undefined) return { name: shot, outcome: 'taken' };
              const outcome = held.matched
                ? 'as the baseline'
                : outcomeOf(picture, join(held.baseline, file));
              return { name: shot, outcome };
            })
          : [],
    })),
  };
}

/** What is wrong with a gallery, one line each, with the graph and the state it is of. */
export function problemsOf({ id, states }: FlowGallery): string[] {
  return states.flatMap(({ state, status, captures }) => {
    if (status !== 'captured') return [`${id}: ${state}: ${status}`];
    return captures.flatMap(({ name: shot, outcome, error }) => {
      if (outcome === 'failed') return [`${id}: ${state}: ${shot}: ${error}`];
      if (outcome === 'changed')
        return [`${id}: ${state}: ${shot} is not its baseline any more`];
      if (outcome === 'new')
        return [`${id}: ${state}: ${shot} has no baseline`];
      return [];
    });
  });
}

/** How a run of delurio ended: 0 it passed, 1 it did not, 2 it could not run; and why, one line each. */
export interface Verdict {
  readonly status: 0 | 1 | 2;
  readonly problems: readonly string[];
}

/**
 * Judges a run by delurio's exit code and the galleries read of it. delurio ends a run with 1 for a
 * capture with no baseline too, so of a run that is held to none its 1 says nothing: what was captured
 * does.
 */
export function judge(
  code: number,
  held: boolean,
  galleries: readonly FlowGallery[]
): Verdict {
  const problems = galleries.flatMap(problemsOf);
  if (code !== 0 && code !== 1)
    return {
      status: 2,
      problems: [
        `delurio could not take the gallery (exit ${code})`,
        ...problems,
      ],
    };
  if (held && code === 1 && problems.length === 0) {
    const flows = galleries.map(({ id }) => id).join(', ');
    return {
      status: 1,
      problems: [
        `${flows}: delurio fails it for what is not told here: read its gallery.md`,
      ],
    };
  }
  return { status: problems.length > 0 ? 1 : 0, problems };
}

/** The accessibility findings by graph id and state; a state that was scanned and is clean has none. */
export function a11yOf(
  galleries: readonly FlowGallery[]
): Record<string, Record<string, readonly unknown[]>> {
  return Object.fromEntries(
    galleries.map(({ id, states }) => [
      id,
      Object.fromEntries(
        states
          .filter(
            ({ status, findings }) =>
              status === 'captured' || findings.length > 0
          )
          .map(({ state, findings }) => [state, findings])
      ),
    ])
  );
}

/** The rule a finding breaks, where delurio names it so. */
const ruleOf = (finding: unknown): string => {
  const read = z.looseObject({ rule: z.string() }).safeParse(finding);
  return read.success ? read.data.rule : 'a rule';
};

const count = (number: number, one: string, more = `${one}s`) =>
  `${number} ${number === 1 ? one : more}`;

/** A cell or a line of the summary: words of the page must not end the table or open a tag. */
const plain = (text: string) =>
  text.replace(/[\r\n]+/g, ' ').replace(/[\\|`<>*_[\]]/g, '\\$&');

/** The job's summary, in Markdown. `problems` are the ones of the run, those of no state included. */
export function summaryOf(
  galleries: readonly FlowGallery[],
  problems: readonly string[]
): string {
  const states = galleries.flatMap((gallery) => gallery.states);
  const having = (what: Capture['outcome'], among: readonly GalleryState[]) =>
    among.filter(({ captures }) =>
      captures.some(({ outcome }) => outcome === what)
    ).length;
  const captured = (among: readonly GalleryState[]) =>
    among.filter(({ status }) => status === 'captured').length;
  const found = (among: readonly GalleryState[]) =>
    among.reduce((sum, { findings }) => sum + findings.length, 0);
  const compared = galleries.filter((gallery) => gallery.compared);
  const held = compared.flatMap((gallery) => gallery.states);

  const lines = [
    '## State gallery',
    '',
    `${count(captured(states), 'state')} of ${states.length} captured, of ${count(galleries.length, 'flow')}. ` +
      `Of the ${count(held.length, 'state')} held to baselines, ${having('changed', held)} changed and ` +
      `${having('new', held)} had none. ` +
      `${count(found(states), 'accessibility finding')}.`,
    '',
  ];
  if (problems.length > 0)
    lines.push(
      '### What fails it',
      '',
      ...problems.map((problem) => `- ${plain(problem)}`),
      ''
    );
  if (galleries.length > 0) {
    lines.push(
      '| Flow | States | Captured | Changed | Accessibility findings |',
      '| --- | ---: | ---: | ---: | ---: |',
      ...galleries.map(
        ({ id, states: of, compared: isCompared }) =>
          `| ${plain(id)} | ${of.length} | ${captured(of)} | ` +
          `${isCompared ? having('changed', of) : 'not compared'} | ${found(of)} |`
      ),
      ''
    );
  }
  const findings = galleries.flatMap(({ id, states: of }) =>
    of
      .filter((state) => state.findings.length > 0)
      .map(
        (state) =>
          `- ${plain(`${id}: ${state.state}`)}: ${plain([...new Set(state.findings.map(ruleOf))].join(', '))}`
      )
  );
  if (findings.length > 0)
    lines.push('### Accessibility findings', '', ...findings, '');
  return `${lines.join('\n')}\n`;
}

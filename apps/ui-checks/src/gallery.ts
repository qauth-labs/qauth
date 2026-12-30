/**
 * What a state gallery of delurio found (#567): its report, `gallery.json`, read with the pictures
 * beside it, and the summary and the accessibility results made of it. Pure but for reading files, and for
 * `addExpected`, which writes the baselines beside the captures that changed.
 *
 * The report is of the pinned delurio's own format, `delurio-gallery/0`; this reads the keys named below, and
 * refuses a report without them. How a capture stands to its baseline is delurio's to say. What the gallery must hold
 * is the graph's and the binding's, so a state, a theme or a width the report leaves out is missed.
 */
import { copyFileSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { z } from 'zod';

import type { Matrix } from './bindings.ts';

/** A name that is a folder or a file under the gallery's: never a path. */
const name = z.string().regex(/^[\w-][\w.-]*$/);

const gallerySchema = z.looseObject({
  schema: z.literal('delurio-gallery/0'),
  states: z
    .array(
      z.looseObject({
        state: name,
        /** `captured`; or `not reached`, `differs` (its screen is not the graph's) or `error`, and why. */
        status: z.string(),
        why: z.string().optional(),
        captures: z.array(
          z.looseObject({
            theme: name,
            width: z.int().positive(),
            /** How it stands to its baseline; none where the captures become the baselines. */
            baseline: z.string().optional(),
            /** How much of it changed, in words. */
            changed: z.string().optional(),
            /** Why it was not taken, or not scanned. */
            error: z.string().optional(),
            /** The scan's own report: none where nothing was scanned. */
            scan: z.looseObject({}).optional(),
          })
        ),
        /** The WCAG 2.2 AA rules the state breaks, in any of its captures: an empty list for none. */
        findings: z.array(z.unknown()),
      })
    )
    .min(1),
});

type Reported = z.infer<
  typeof gallerySchema
>['states'][number]['captures'][number];

export interface Capture {
  /** `<theme>-<width>`, which is its picture's name too. */
  readonly name: string;
  readonly outcome: 'as the baseline' | 'changed' | 'new' | 'failed' | 'taken';
  /** Why it failed, or how much of it changed. */
  readonly why?: string | undefined;
}

export interface GalleryState {
  readonly state: string;
  readonly status: string;
  /** Why it was not captured. */
  readonly why?: string | undefined;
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

/** What delurio says of a capture that is held to a baseline. */
const MARKS: Readonly<Record<string, Capture['outcome']>> = {
  same: 'as the baseline',
  changed: 'changed',
  new: 'new',
};

function captureOf(
  shot: string,
  picture: string,
  reported: Reported | undefined,
  held: boolean
): Capture {
  const failed = (why: string): Capture => ({
    name: shot,
    outcome: 'failed',
    why,
  });
  if (reported?.error !== undefined) return failed(reported.error);
  if (reported === undefined || !existsSync(picture))
    return failed('delurio left no picture of it');
  if (reported.scan === undefined)
    return failed('delurio did not scan it for accessibility');
  const outcome = MARKS[reported.baseline ?? ''];
  if (outcome !== undefined)
    return { name: shot, outcome, why: reported.changed };
  return held
    ? failed('delurio does not say how it stands to its baseline')
    : { name: shot, outcome: 'taken' };
}

/**
 * Reads the gallery delurio wrote to `folder`, which must hold all of `matrix`: a capture the report
 * leaves out, or whose picture is not there, has failed, and a state it leaves out was not captured.
 * `held` says whether the captures were held to baselines.
 */
export function readGallery(
  id: string,
  folder: string,
  matrix: Matrix,
  held: boolean
): FlowGallery {
  const { states: reported } = gallerySchema.parse(
    JSON.parse(readFileSync(join(folder, 'gallery.json'), 'utf8'))
  );
  const missing = matrix.states
    .filter((state) => !reported.some((one) => one.state === state))
    .map((state) => ({
      state,
      status: "not in delurio's report",
      // The replay holds that call while it looks (delurio's SPEC.md §7); it looks at no such state without it.
      why: 'a state that waits for the server is captured only where its binding names the call',
      captures: [],
      findings: [],
    }));
  return {
    id,
    compared: held,
    states: [...reported, ...missing].map(
      ({ state, status, why, captures, findings }) => ({
        state,
        status,
        why,
        findings,
        captures:
          status === 'captured' || status === 'error'
            ? matrix.themes.flatMap((theme) =>
                matrix.widths.map((width) => {
                  const shot = `${theme}-${width}`;
                  return captureOf(
                    shot,
                    join(folder, 'captures', state, `${shot}.png`),
                    captures.find(
                      (one) => one.theme === theme && one.width === width
                    ),
                    held
                  );
                })
              )
            : [],
      })
    ),
  };
}

/**
 * Puts the baseline of each capture that changed beside it, as `<theme>-<width>.expected.png`. delurio writes the
 * capture (`.png`) and the difference (`.diff.png`) to `folder` and leaves the baseline in `baselines`, but whoever
 * opens the folder CI uploads has no checkout to find it in.
 */
export function addExpected(
  { states }: FlowGallery,
  folder: string,
  baselines: string
): void {
  for (const { state, captures } of states)
    for (const { name: shot, outcome } of captures)
      if (outcome === 'changed')
        copyFileSync(
          join(baselines, state, `${shot}.png`),
          join(folder, 'captures', state, `${shot}.expected.png`)
        );
}

const because = (why: string | undefined) =>
  why === undefined || why === '' ? '' : `: ${why}`;

/** What is wrong with a gallery, one line each, with the graph and the state it is of. */
export function problemsOf({ id, compared, states }: FlowGallery): string[] {
  return states.flatMap(({ state, status, why, captures }) => {
    const wrong = captures.flatMap(({ name: shot, outcome, why: how }) => {
      const at = `${id}: ${state}: ${shot}`;
      if (outcome === 'failed') return [`${at}${because(how)}`];
      if (outcome === 'changed')
        return [`${at} is not its baseline any more${because(how)}`];
      if (outcome === 'new' && compared) return [`${at} has no baseline`];
      return [];
    });
    return status === 'captured' || (status === 'error' && wrong.length > 0)
      ? wrong
      : [`${id}: ${state}: ${status}${because(why)}`];
  });
}

/** How a run of delurio ended: 0 it passed, 1 it did not, 2 it could not run; and why, one line each. */
export interface Verdict {
  readonly status: 0 | 1 | 2;
  readonly problems: readonly string[];
}

/**
 * Judges a run of these flows by delurio's exit code and the galleries read of it. delurio ends a run with 1 for a
 * capture with no baseline too, which is no fault in a flow that is held to none. Its 1 with no such capture, and
 * nothing else to show for it, fails the run.
 */
export function judge(
  code: number,
  flows: readonly string[],
  galleries: readonly FlowGallery[]
): Verdict {
  const named = flows.join(', ');
  const problems = galleries.flatMap(problemsOf);
  if (code !== 0 && code !== 1)
    return {
      status: 2,
      problems: [
        `${named}: delurio could not take the gallery (exit ${code}); its output says of which, and why`,
        ...problems,
      ],
    };
  const isNew = galleries.some(({ states }) =>
    states.some(({ captures }) =>
      captures.some(({ outcome }) => outcome === 'new')
    )
  );
  if (code === 1 && problems.length === 0 && !isNew)
    return {
      status: 1,
      problems: [
        `${named}: delurio fails it for what is not told here: read its gallery.md`,
      ],
    };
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

import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

import type { Flow, Scalar } from '@delurio/cli/graph';
import { Model, type Step } from '@delurio/cli/model';
import { readYaml } from '@delurio/cli/yaml';

/**
 * WALKS OF A FLOW GRAPH BY QAUTH'S OWN TESTS (ADR-021 §3), for what no replay reaches: an engine that
 * answers its caller with data and not over HTTP, a background job, a store or a signer that fails.
 *
 * A test says where the walk starts and which events it sends, as a binding's scenario does. The graph
 * says which states and transitions that is, and what the last state answers. The test then makes the
 * same thing happen in the real code and returns what that code answered. The walk counts as reached
 * only when the answer is the graph's, so a test cannot name a state it did not get to.
 *
 * With QAUTH_FLOW_REPORTS set to a folder, each test file writes a `delurio-coverage/0` report there,
 * which CI's `graphs-coverage` job reads beside the replays' own. `nx run graphs:flow-tests` sets it.
 */

const FLOWS = resolve(import.meta.dirname, '../../../../../graphs/flows');
/** A walk of more steps goes round. */
const MOST_STEPS = 200;
/** A plan that leaves more starts than this open says too little, and takes long to hold. */
const MOST_STARTS = 500;

/** An event of a walk; `then` says how what the step leaves to chance (`havoc`) comes out. */
export type WalkEvent =
  | string
  | { readonly event: string; readonly then: Readonly<Record<string, Scalar>> };

export interface WalkPlan {
  /**
   * The state the test starts from, where another walk covers the way to it. Nothing before it counts
   * as reached. Left out, the walk starts where the flow does.
   */
  readonly from?: string;
  /** What differs from the start of the flow's main story. */
  readonly given?: Readonly<Record<string, Scalar>>;
  /** The events, in order. `always` and `DONE` pass by themselves where no event of the list is taken. */
  readonly events: readonly WalkEvent[];
  /** The state the walk ends in. The graph has to agree. */
  readonly ends: string;
}

export interface WalkPath {
  /** The start of the main story with what the plan changes: what the test brings about. */
  readonly given: Readonly<Record<string, Scalar>>;
  readonly states: readonly string[];
  /** `<state>|<event or always>|<alternative>`, as delurio names a transition. */
  readonly transitions: readonly string[];
  /** What the graph says the last state answers, when it says so. */
  readonly response: unknown;
}

/** Whether a text of a response is a value and not words about one ("the request id"). */
const isValue = (text: string): boolean =>
  !/\s|</.test(text) || /^[\w-]+\/[\w.+-]+; [\w-]+=\S+$/.test(text);

/**
 * Where an answer differs from what a state's `response` declares: a number, a boolean, `null` and a
 * text without spaces, or a media type, is held exactly, and words about a value only ask that there is one.
 */
export function differences(
  declared: unknown,
  answered: unknown,
  at = 'answer'
): string[] {
  if (
    typeof declared === 'object' &&
    declared !== null &&
    !Array.isArray(declared)
  ) {
    if (typeof answered !== 'object' || answered === null) {
      return [`${at} is ${JSON.stringify(answered)}, not an object`];
    }
    const fields = answered as Readonly<Record<string, unknown>>;
    return Object.entries(declared).flatMap(([key, value]) =>
      differences(value, fields[key], `${at}.${key}`)
    );
  }
  if (Array.isArray(declared)) {
    if (!Array.isArray(answered) || answered.length !== declared.length) {
      return [
        `${at} is ${JSON.stringify(answered)}, not a list of ${declared.length}`,
      ];
    }
    return declared.flatMap((value, i) =>
      differences(value, answered[i], `${at}[${i}]`)
    );
  }
  if (typeof declared === 'string' && !isValue(declared)) {
    return answered === undefined || answered === null
      ? [`${at} is missing: ${declared}`]
      : [];
  }
  // A header may have parameters after the value, as delurio's replay reads one (SPEC.md §7).
  const withParameters =
    /^answer\.headers\.[^.]+$/.test(at) &&
    typeof answered === 'string' &&
    answered.startsWith(`${String(declared)};`);
  return declared === answered || withParameters
    ? []
    : [`${at} is ${JSON.stringify(answered)}, not ${JSON.stringify(declared)}`];
}

/** Of the ways one event can go, the one that `then` says, which changes nothing else by chance. */
function chosen(
  model: Model,
  steps: readonly Step[],
  before: readonly Scalar[],
  then: Readonly<Record<string, Scalar>>
): Step | undefined {
  const kept = (step: Step) =>
    step.ctx.filter((value, i) => value === before[i]).length;
  return steps
    .filter((step) =>
      Object.entries(then).every(
        ([name, value]) => step.ctx[model.vars.indexOf(name)] === value
      )
    )
    .reduce<Step | undefined>(
      (best, step) =>
        best === undefined || kept(step) > kept(best) ? step : best,
      undefined
    );
}

/** The way a plan takes through the graph. */
export function pathOf(flow: Flow, plan: WalkPlan): WalkPath {
  const model = new Model(flow);
  const main = (
    flow as { readonly main?: { readonly given?: Record<string, Scalar> } }
  ).main;
  const given = { ...main?.given, ...plan.given };
  const starts = model.initials(given);
  if (starts.length > MOST_STARTS) {
    throw new Error(
      `${flow.id}: ${starts.length} starts have ${JSON.stringify(given)}: give more`
    );
  }
  const paths = starts.map((start) => pathFrom(flow, model, plan, start));
  const [path] = paths;
  if (path === undefined)
    throw new Error(`${flow.id}: no start has ${JSON.stringify(given)}`);
  if (new Set(paths.map(({ transitions }) => transitions.join())).size > 1) {
    throw new Error(
      `${flow.id}: the walk depends on more than its given, ${JSON.stringify(given)}`
    );
  }
  return { ...path, given };
}

function pathFrom(
  flow: Flow,
  model: Model,
  plan: WalkPlan,
  start: Scalar[]
): Omit<WalkPath, 'given'> {
  const left = [...plan.events];
  const from = plan.from ?? flow.initial;
  if (flow.states[from] === undefined)
    throw new Error(`${flow.id} has no state ${from}`);
  const states = [from];
  const transitions: string[] = [];
  let at: { state: string; ctx: Scalar[] } = { state: from, ctx: start };
  for (;;) {
    const steps = model.steps(at.state, at.ctx);
    const [first] = left;
    const { event, then } =
      typeof first === 'object'
        ? first
        : { event: first, then: {} as Record<string, Scalar> };
    let step = steps.find((candidate) => candidate.event === null);
    if (step === undefined && event !== undefined) {
      const ways = steps.filter((candidate) => candidate.event === event);
      step = chosen(model, ways, at.ctx, then);
      if (step !== undefined) left.shift();
      else if (ways.length > 0) {
        throw new Error(
          `${flow.id}: ${event} in ${at.state} never gives ${JSON.stringify(then)}`
        );
      }
    }
    step ??= chosen(
      model,
      steps.filter((candidate) => candidate.event === 'DONE'),
      at.ctx,
      {}
    );
    if (step === undefined) break;
    transitions.push(step.taken);
    states.push(step.target);
    at = { state: step.target, ctx: step.ctx };
    if (transitions.length > MOST_STEPS)
      throw new Error(`${flow.id}: the walk goes round`);
  }
  if (left.length > 0) {
    throw new Error(
      `${flow.id}: ${at.state} does not take ${JSON.stringify(left[0])}`
    );
  }
  if (at.state !== plan.ends) {
    throw new Error(
      `${flow.id}: the graph ends this walk in ${at.state}, not in ${plan.ends}`
    );
  }
  return { states, transitions, response: flow.states[at.state]?.response };
}

interface Reached {
  readonly states: Set<string>;
  readonly transitions: Set<string>;
}
const reached = new Map<string, Reached>();
/** A folder of its own for each test file, as each replay has one. */
const REPORT = join(randomUUID(), 'coverage.json');

function record(id: string, path: Omit<WalkPath, 'given'>): void {
  const flow = reached.get(id) ?? { states: new Set(), transitions: new Set() };
  reached.set(id, flow);
  for (const state of path.states) flow.states.add(state);
  for (const transition of path.transitions) flow.transitions.add(transition);
  const folder = process.env['QAUTH_FLOW_REPORTS'];
  if (!folder) return;
  const report = join(folder, REPORT);
  mkdirSync(dirname(report), { recursive: true });
  const flows = Object.fromEntries(
    [...reached].map(([name, { states, transitions }]) => [
      name,
      { states: [...states], transitions: [...transitions] },
    ])
  );
  writeFileSync(
    report,
    `${JSON.stringify({ schema: 'delurio-coverage/0', flows }, null, 2)}\n`
  );
}

export interface FlowWalks {
  readonly id: string;
  /** The way a plan takes through the graph, for a test that cannot read it (`flow-walk-browser.ts`). */
  path(plan: WalkPlan): WalkPath;
  /**
   * Makes the walk happen and holds what the code answered to the last state's `response`. `run`
   * asserts what the answer alone does not show, such as the state before it or what was written, and
   * returns the answer in the graph's words; it may return nothing only where the state declares none.
   */
  walk(plan: WalkPlan, run: (path: WalkPath) => unknown): Promise<void>;
}

/**
 * The walks of one flow.
 *
 * @param folder the flow's folder under graphs/flows, such as `core/required-actions`
 */
export function flowWalks(folder: string): FlowWalks {
  const flow = readYaml(
    readFileSync(join(FLOWS, folder, 'flow.yaml'), 'utf8')
  ) as Flow;
  return {
    id: flow.id,
    path: (plan) => pathOf(flow, plan),
    async walk(plan, run) {
      const path = pathOf(flow, plan);
      const answered = await run(path);
      if (path.response !== undefined) {
        const wrong = differences(path.response, answered);
        if (wrong.length > 0) {
          throw new Error(
            `${flow.id}: ${plan.ends} is not what was answered: ${wrong.join('; ')}`
          );
        }
      }
      record(flow.id, path);
    },
  };
}

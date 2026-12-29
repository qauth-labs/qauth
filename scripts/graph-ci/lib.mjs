/**
 * The rules behind CI's `graphs-coverage` job (#568, ADR-021 §3): which reports of the replays must be
 * there, what delurio's coverage command said of them, and the job summary. `coverage.mjs` and
 * `diff.mjs` read the files and run delurio; this module works on plain values, so the tests drive it
 * on them.
 *
 * It fails closed: a report that is missing, empty or malformed is a problem, and so is a bound flow
 * no report names. None of them counts as "nothing was left out".
 */

const REPORT_SCHEMA = 'delurio-coverage/0';

/**
 * The flows a `coverage.json` of delurio's names.
 *
 * @param {string} text the file's contents
 * @returns {string[]}
 * @throws Error when it is no such report, or it reaches nothing
 */
export function flowsOfReport(text) {
  if (text.trim() === '') throw new Error('the file is empty');
  const report = JSON.parse(text);
  if (report?.schema !== REPORT_SCHEMA)
    throw new Error(`its schema is not ${REPORT_SCHEMA}`);
  const flows = Object.entries(report.flows ?? {});
  if (flows.length === 0) throw new Error('it names no flow');
  for (const [id, reached] of flows) {
    if (
      !Array.isArray(reached?.states) ||
      !Array.isArray(reached.transitions)
    ) {
      throw new Error(`it gives no list of states and transitions for ${id}`);
    }
  }
  return flows.map(([id]) => id);
}

/**
 * What the replays left out of their reports: one line per flow that has a replay and is in none of
 * that replay's reports.
 *
 * @param {readonly { id: string, replay?: string }[]} flows the flows the job checks
 * @param {Readonly<Record<string, ReadonlySet<string>>>} reported by replay, the flows its reports name
 * @returns {string[]}
 */
export function missingFlows(flows, reported) {
  return flows
    .filter(
      ({ id, replay }) => replay !== undefined && !reported[replay]?.has(id)
    )
    .map(
      ({ id, replay }) =>
        `${id} has a binding, and no report of the ${replay} replay names it`
    );
}

const HEAD =
  /^(\S+): (\d+) of (\d+) states, (\d+) of (\d+) transitions reached(?: \(no report names it\))?$/;
const NOT_REACHED = /^ {2}not reached: ((?:state|transition) .+)$/;

/**
 * What `delurio coverage` printed, flow by flow.
 *
 * @param {string} text its standard output
 * @returns {{ id: string, states: [number, number], transitions: [number, number], notReached: string[] }[]}
 */
export function readCoverage(text) {
  const flows = [];
  for (const line of text.split('\n')) {
    const head = HEAD.exec(line);
    if (head !== null) {
      const [states, allStates, transitions, allTransitions] = head
        .slice(2)
        .map(Number);
      flows.push({
        id: head[1],
        states: [states, allStates],
        transitions: [transitions, allTransitions],
        notReached: [],
      });
      continue;
    }
    const left = NOT_REACHED.exec(line);
    if (left !== null) flows.at(-1)?.notReached.push(left[1]);
  }
  return flows;
}

const REPLAYS = { http: 'HTTP', browser: 'browser' };
/** What reaches a flow: its replay, QAuth's own tests, both or neither. */
const reachedBy = ({ replay, tested }) =>
  [REPLAYS[replay], tested ? 'tests' : undefined].filter(Boolean).join(', ') ||
  'none yet';
const isWalked = ({ replay, tested }) =>
  replay !== undefined || tested === true;
const over = ([reached, all]) => `${reached} / ${all}`;
const sum = (list, of) => list.reduce((total, item) => total + of(item), 0);

/**
 * The job summary: what is wrong with the reports, one row per flow, and what the walked flows left
 * out. What the others left out is every state they have, so the log and the artifact name it.
 *
 * @param {object} found
 * @param {readonly { id: string, replay?: string, tested?: boolean, states: [number, number], transitions: [number, number], notReached: string[] }[]} found.flows
 * @param {readonly string[]} found.problems
 * @param {number} found.skipped how many flows with screens were not checked, as no browser replay ran
 * @returns {string} Markdown
 */
export function summaryOf({ flows, problems, skipped }) {
  const lines = ['## Graph coverage', ''];
  const covered = flows.filter(
    ({ notReached }) => notReached.length === 0
  ).length;
  const total = (key, at) => sum(flows, (flow) => flow[key][at]);
  lines.push(
    `The replays and the flow tests reached ${total('states', 0)} of ${total('states', 1)} states and ` +
      `${total('transitions', 0)} of ${total('transitions', 1)} transitions. ` +
      `${covered} of ${flows.length} flows are reached whole. ` +
      'A state or a transition neither reaches fails this job (ADR-021 §3).',
    ''
  );
  if (skipped > 0) {
    lines.push(
      `**UI flows were skipped.** The \`ui-checks\` project is not affected by this change, so no browser replay ran: ` +
        `${skipped} flows with screens are not checked, and the table holds protocol flows only.`,
      ''
    );
  }
  if (problems.length > 0) {
    lines.push(
      '### The reports are not complete',
      '',
      ...problems.map((p) => `- ${p}`),
      ''
    );
  }
  if (flows.length > 0) {
    const rank = (flow) => (isWalked(flow) ? 0 : 1);
    lines.push(
      '| Flow | Reached by | States | Transitions |',
      '| --- | --- | ---: | ---: |'
    );
    for (const flow of flows.toSorted((a, b) => rank(a) - rank(b))) {
      lines.push(
        `| \`${flow.id}\` | ${reachedBy(flow)} | ${over(flow.states)} | ${over(flow.transitions)} |`
      );
    }
    lines.push('');
  }
  for (const { id, notReached } of flows.filter(
    (flow) => isWalked(flow) && flow.notReached.length > 0
  )) {
    lines.push(
      `<details><summary>${id}: ${notReached.length} not reached</summary>`,
      '',
      ...notReached.map((what) => `- \`${what}\``),
      '',
      '</details>',
      ''
    );
  }
  return `${lines.join('\n')}\n`;
}

/**
 * The folders of the graphs a change touches, from the files it touches: the nearest folder that
 * holds a `flow.yaml` or a `nav.yaml`, or the domain's. A binding says how a graph is replayed and
 * nothing of what it means, so it changes none.
 *
 * @param {readonly string[]} files relative to the repository root
 * @param {(folder: string) => boolean} isGraph whether the folder holds a graph, before or after
 * @returns {string[]}
 */
export function changedGraphs(files, isGraph) {
  /** @type {Set<string>} */
  const folders = new Set();
  for (const file of files.filter((path) => !path.endsWith('/binding.yaml'))) {
    const parts = file.split('/').slice(0, -1);
    while (parts.length > 0 && !isGraph(parts.join('/'))) parts.pop();
    if (parts.length > 0) folders.add(parts.join('/'));
  }
  return [...folders].sort((a, b) => (a < b ? -1 : 1));
}

/** `text`, cut at the last line that ends within `limit` characters, and a line that says so. */
export function shortened(text, limit) {
  if (text.length <= limit) return text;
  const end = text.lastIndexOf('\n', limit);
  return `${text.slice(0, end === -1 ? limit : end)}\n\n_Cut here: the rest is in the job's log._\n`;
}

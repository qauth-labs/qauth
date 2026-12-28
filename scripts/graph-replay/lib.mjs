/**
 * The rules of a replay over HTTP (#565), as delurio's SPEC.md §7 gives them: how a binding is read,
 * what a request becomes, which states a walk passes, and what an answer is held to. Pure functions;
 * `replay.mjs` reads the files, sends the requests and runs the commands.
 */

/** What stops a replay before its walks, or makes a walk impossible: a binding that asks for what is not there. */
export class ReplayError extends Error {
  name = 'ReplayError';
}

/** The variable that confirms the target server may be written to. */
export const ALLOW_WRITES = 'QAUTH_GRAPH_ALLOW_WRITES';

const isMap = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * The server a replay drives, from the environment. The confirmation is checked first, before
 * anything else is read, so a run against the wrong server stops before it sends a request.
 */
export function targetOf(env) {
  if (env[ALLOW_WRITES] !== '1') {
    throw new ReplayError(
      `refusing to start: a replay creates users and clients on the server it targets. Set ${ALLOW_WRITES}=1 to confirm that this server may be written to.`
    );
  }
  const base = env.QAUTH_BASE_URL?.trim();
  if (!base) throw new ReplayError('refusing to start: QAUTH_BASE_URL is not set.');
  const url = URL.canParse(base) ? new URL(base) : undefined;
  if (url?.protocol !== 'http:' && url?.protocol !== 'https:') {
    throw new ReplayError('refusing to start: QAUTH_BASE_URL is no http or https address.');
  }
  // The address is printed and is no secret, so it may hold none.
  if (url.username || url.password || url.search || url.hash) {
    throw new ReplayError(
      'refusing to start: QAUTH_BASE_URL must have no user, no query and no fragment.'
    );
  }
  return base.replace(/\/$/, '');
}

/** Where a store is, for the log: its host and its name, and nothing it is opened with. */
export function storeOf(address) {
  if (!URL.canParse(address)) return 'an address that cannot be read';
  const { host, pathname } = new URL(address);
  return `${host}${pathname}`;
}

/** Two maps as one, key by key at every depth; what `over` gives comes in the place of anything but a map. */
export function merged(under, over) {
  if (!isMap(under) || !isMap(over)) return over === undefined ? under : over;
  const all = { ...under };
  for (const [key, value] of Object.entries(over)) all[key] = merged(all[key], value);
  return all;
}

/** What this replay acts on, by where a binding or a graph writes it. */
const KNOWN = {
  scenario: ['given', 'as', 'signIn', 'vars', 'setup', 'teardown', 'request', 'walks', 'skip'],
  state: ['before', 'response'],
  response: ['status', 'headers', 'body'],
  action: ['request', 'run', 'expect', 'keep', 'repeat'],
  request: ['method', 'url', 'query', 'headers', 'form', 'json', 'body'],
};

/** Refuses a key this replay would pass over: what it does not check must not read as checked. */
export function held(kind, value = {}) {
  const other = Object.keys(value).find((key) => !KNOWN[kind].includes(key));
  if (other !== undefined) throw new ReplayError(`${kind}.${other} is not supported`);
  return value;
}

const BODIES = ['form', 'json', 'body'];

/**
 * A scenario's `request` over one an event sends: `query`, `form`, `headers` and `json` key by key,
 * any other key in the event's place, and a key set to null left out.
 */
export function overRequest(request, over = {}) {
  const all = { ...request };
  for (const [key, value] of Object.entries(over)) {
    if (value === null) delete all[key];
    else if (isMap(value)) {
      const entries = new Map(Object.entries(isMap(all[key]) ? all[key] : {}));
      for (const [name, given] of Object.entries(value)) {
        // A header's name has no case, and one request has it once.
        const known =
          key === 'headers'
            ? [...entries.keys()].find((other) => other.toLowerCase() === name.toLowerCase())
            : name;
        entries.delete(known);
        if (given !== null) entries.set(name, given);
      }
      all[key] = Object.fromEntries(entries);
    } else all[key] = value;
  }
  if (BODIES.filter((body) => all[body] !== undefined).length > 1) {
    throw new ReplayError("a request has one body: set the event's to null to send another");
  }
  return all;
}

/** A value at a dotted path, or undefined. */
export function at(value, path) {
  return path
    .split('.')
    .reduce((found, key) => (Object.hasOwn(Object(found), key) ? found[key] : undefined), value);
}

const PLACEHOLDER = /\{([A-Za-z_][\w-]*(?:\.[\w-]+)*)\}/g;

/**
 * Fills every `{placeholder}` of the texts in `value`, at any depth. `valueOf` gives a name's
 * `{ value, literal }`, or throws. What the binding wrote may name other values and is filled in
 * turn; what came from outside it, an answer or the environment, is `literal` and never is: a server
 * that answers `{env.NAME}` would get that variable in the next request.
 */
export function filled(value, valueOf, within = []) {
  if (Array.isArray(value)) return value.map((item) => filled(item, valueOf, within));
  if (isMap(value)) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, filled(item, valueOf, within)])
    );
  }
  if (typeof value !== 'string') return value;
  return value.replace(PLACEHOLDER, (_, name) => {
    if (within.includes(name)) throw new ReplayError(`{${name}} is filled from itself`);
    const { value: found, literal } = valueOf(name);
    if (isMap(found) || Array.isArray(found)) throw new ReplayError(`{${name}} is no text`);
    return literal ? String(found) : filled(String(found), valueOf, [...within, name]);
  });
}

/** The regular expression a text between slashes is, or null. */
const pattern = (value) =>
  typeof value === 'string' && value.length > 2 && value.startsWith('/') && value.endsWith('/')
    ? new RegExp(value.slice(1, -1), 's')
    : null;

/** Whether `got` is what `expected` says: the same value, or a text its regular expression finds. */
const agrees = (expected, got) => {
  const wanted = pattern(expected);
  if (wanted === null) return expected === got;
  if (got === undefined || got === null) return false;
  return wanted.test(typeof got === 'object' ? JSON.stringify(got) : String(got));
};

function bodyMismatches(expected, got, path) {
  if (!isMap(expected)) {
    if (Array.isArray(expected) && JSON.stringify(expected) === JSON.stringify(got)) return [];
    if (got === undefined) return [`${path} is missing`];
    return agrees(expected, got) ? [] : [`${path} is not ${JSON.stringify(expected)}`];
  }
  if (!isMap(got)) return [`${path} is no JSON object`];
  return [
    ...Object.entries(expected).flatMap(([key, value]) =>
      bodyMismatches(value, got[key], `${path}.${key}`)
    ),
    ...Object.keys(got)
      .filter((key) => !Object.hasOwn(expected, key))
      .map((key) => `${path}.${key} is a field the graph does not declare`),
  ];
}

/**
 * How an answer differs from the `response` of a state, one line each. A line gives what the graph
 * expects and never what the answer holds, but for its status: a body or a header may carry a token.
 *
 * @param expected the state's `response`, the binding's over it, its placeholders filled in
 * @param answer `{ status, headers, text, json }`; each header a list of its values, by its lower-case name
 */
export function mismatches(expected, answer) {
  const found = [];
  const { status, headers = {}, body } = expected;
  if (status !== undefined) {
    const same = /^[1-5]xx$/.test(status)
      ? String(answer.status)[0] === status[0]
      : String(answer.status) === String(status);
    if (!same) found.push(`the status is ${answer.status}, not ${status}`);
  }
  for (const [name, value] of Object.entries(headers)) {
    const values = answer.headers[name.toLowerCase()];
    if (values === undefined) found.push(`the header ${name} is missing`);
    else if (!values.some((got) => agrees(String(value), got) || got.startsWith(`${value};`))) {
      found.push(`the header ${name} is not ${JSON.stringify(value)}`);
    }
  }
  if (isMap(body)) found.push(...bodyMismatches(body, answer.json, 'the body'));
  else if (body !== undefined && !agrees(String(body), answer.text)) {
    found.push(`the body is not ${JSON.stringify(body)}`);
  }
  return found;
}

/** The transition `<state>|<event or always>|<alternative>` of a flow, as the graph writes it. */
function transitionOf(flow, taken) {
  const [state, event, alternative] = taken.split('|');
  const { on, always } = flow.states[state];
  return [event === 'always' ? always : on[event]].flat()[Number(alternative)];
}

/**
 * Takes one event from where a walk is, and then each step the server takes on its own: a transition
 * with no event, and `DONE` of what a state runs. It stops at an exit, or where the next event is
 * waited for.
 *
 * @param model delurio's `Model` of the flow
 * @param from `{ state, ctx }`
 * @returns `{ at, passed }`: where the walk is now, and each step `{ state, taken, effects }` on the
 *   way, `effects` being the ids the binding's `effects` may check after it
 */
export function advance(model, from, event) {
  const passed = [];
  let here = from;
  let wanted = event;
  for (;;) {
    const steps = model.steps(here.state, here.ctx);
    const own = steps.some((step) => step.event === null) ? null : 'DONE';
    const next = steps.filter((step) => step.event === (wanted ?? own));
    if (next.length === 0) {
      if (wanted === null) return { at: here, passed };
      throw new ReplayError(`the state ${here.state} does not take ${wanted}`);
    }
    if (next.length > 1) throw new ReplayError(`${here.state} leaves by more than one way`);
    const [step] = next;
    const effects = [transitionOf(model.flow, step.taken)?.effect ?? []].flat();
    const { invoke } = model.flow.states[here.state];
    if (step.event === 'DONE' && invoke?.action) effects.push(invoke.action);
    passed.push({ state: step.target, taken: step.taken, effects });
    here = { state: step.target, ctx: step.ctx };
    wanted = null;
    if (passed.length > 1000) throw new ReplayError(`the walk does not stop after ${event}`);
  }
}

/**
 * What a flow's binding names and the flow does not have, or undefined. A misspelt state or effect
 * would be a check that never runs.
 */
export function unknownName(flow, binding) {
  const actions = Object.values(flow.states).map(({ invoke }) => invoke?.action);
  const known = {
    states: Object.keys(flow.states),
    effects: [...Object.keys(flow.effects ?? {}), ...actions],
  };
  for (const [part, names] of Object.entries(known)) {
    const other = Object.keys(binding[part] ?? {}).find((name) => !names.includes(name));
    if (other !== undefined) return `${part}.${other}`;
  }
  const accounts = Object.keys(binding.accounts ?? {});
  const scenario = Object.entries(binding.scenarios ?? {}).find(
    ([, { as }]) => as !== undefined && !accounts.includes(as)
  );
  return scenario && `the account ${scenario[1].as} of ${scenario[0]}`;
}

/** The cookies of one walk, as a browser keeps them. */
export class CookieJar {
  #cookies = new Map();

  /** Keeps what an answer from `url` sets. */
  take(url, setCookies = []) {
    for (const line of setCookies) {
      const [pair, ...rest] = line.split(';').map((part) => part.trim());
      const name = pair.slice(0, pair.indexOf('='));
      const attributes = new Map(
        rest.map((part) => {
          const [key, ...value] = part.split('=');
          return [key.toLowerCase(), value.join('=')];
        })
      );
      const given = attributes.get('path');
      const path = given?.startsWith('/') ? given : url.pathname.replace(/\/[^/]*$/, '') || '/';
      const key = `${url.hostname} ${path} ${name}`;
      const age = attributes.get('max-age');
      const ended =
        age === undefined
          ? Date.parse(attributes.get('expires')) <= Date.now()
          : !(Number(age) > 0);
      if (ended) this.#cookies.delete(key);
      else {
        const value = pair.slice(name.length + 1);
        this.#cookies.set(key, { host: url.hostname, path, name, value });
      }
    }
  }

  #for(url) {
    return [...this.#cookies.values()].filter(
      ({ host, path }) =>
        host === url.hostname &&
        (url.pathname === path || url.pathname.startsWith(path.endsWith('/') ? path : `${path}/`))
    );
  }

  /** The `Cookie` header for a request to `url`, or undefined. */
  header(url) {
    return (
      this.#for(url)
        .map(({ name, value }) => `${name}=${value}`)
        .join('; ') || undefined
    );
  }

  /** The value of the cookie `name` a request to `url` would send, or undefined. */
  get(url, name) {
    return this.#for(url).find((cookie) => cookie.name === name)?.value;
  }
}

/** A masked value of fewer characters would blank out words of the report that are no secret. */
const SHORTEST_KEPT = 4;

/** The values no report and no log line may show, in each form they are sent in. */
export class Secrets {
  #values = new Set();

  /** A value of the environment or of a dotenv source. Of an address with a password, the password too. */
  add(value) {
    const text = String(value);
    if (text === '') return;
    this.#values.add(text).add(encodeURIComponent(text)).add(JSON.stringify(text).slice(1, -1));
    if (/^[a-z][\w+.-]*:\/\//i.test(text) && URL.canParse(text)) {
      const { password } = new URL(text);
      if (password) this.#values.add(password);
      try {
        if (password) this.#values.add(decodeURIComponent(password));
      } catch {
        // A password with a bare % is itself as it is written.
      }
    }
  }

  /** A value a step kept: a code, a cookie, a header made from a secret. */
  addKept(value) {
    if (String(value).length >= SHORTEST_KEPT) this.add(value);
  }

  /**
   * `text` on one line with every such value masked, the longest first, so that none leaves a part of
   * another. One line, since a CI reads a line that starts with `::` as a command.
   */
  mask(text) {
    return [...this.#values]
      .sort((a, b) => b.length - a.length)
      .reduce((masked, value) => masked.replaceAll(value, '•••'), text)
      .replace(/[\p{Cc}\u2028\u2029]+/gu, ' ');
  }
}

/** The coverage report of a flow's walks (SPEC.md §7, Coverage): a walk that failed reached nothing. */
export function coverageOf(flow, walks) {
  const passed = walks.filter(({ failure }) => failure === undefined);
  const states = new Set(passed.flatMap((walk) => walk.states));
  const transitions = new Set(passed.flatMap((walk) => walk.transitions));
  return {
    schema: 'delurio-coverage/0',
    flows: { [flow.id]: { states: [...states], transitions: [...transitions] } },
  };
}

/** The report for a reader: every walk, the states it reached, and where one that failed stopped. */
export function reportOf(flow, target, walks, skipped) {
  const failed = walks.filter(({ failure }) => failure !== undefined).length;
  const reached = coverageOf(flow, walks).flows[flow.id].states.length;
  return [
    `# ${flow.id}`,
    '',
    `Replayed against ${target}: ${walks.length} walk${walks.length === 1 ? '' : 's'}, ${failed} failed. ${reached} of ${Object.keys(flow.states).length} states reached.`,
    '',
    ...walks.flatMap(({ scenario, events, states, failure }) => [
      `- ${failure === undefined ? 'passed' : 'FAILED'}: ${scenario} (${events.join(', ')})`,
      `  - states: ${states.join(' → ')}`,
      ...(failure === undefined
        ? []
        : [`  - at ${failure.state}:`, ...failure.problems.map((problem) => `    - ${problem}`)]),
    ]),
    ...Object.entries(skipped).map(([scenario, why]) => `- skipped: ${scenario}: ${why.trim()}`),
    '',
  ].join('\n');
}

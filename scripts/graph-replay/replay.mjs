#!/usr/bin/env node
/**
 * A replay of protocol flows over HTTP, against a running QAuth (#565), run by `nx run graphs:replay`.
 *
 * Each walk of a flow's binding is sent to the server as requests, and each state it reaches is held
 * to the answer the graph gives it. The graphs, the bindings and the rules are delurio's (SPEC.md §7
 * of the pinned `@delurio/cli`); its own `replay` needs an account and its hosted engine, which
 * ADR-021 §6 rules out, so this script stands in until it can run here. It reads what QAuth's
 * bindings use and refuses the rest: a scenario lists its `walks`, and a flow has no screen.
 *
 *   node scripts/graph-replay/replay.mjs [--out <folder>] <flow folder>...
 *
 * It needs QAUTH_GRAPH_ALLOW_WRITES=1 and QAUTH_BASE_URL, and what the bindings read from the
 * environment (graphs/bindings/server.binding.yaml). Each flow's replay.md, replay.json and
 * coverage.json go to <out>/<flow id>/ (default: dist/graph-replay). Exit 0 every walk passed, 1 one
 * did not, 2 the replay could not run.
 */
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, parseEnv } from 'node:util';

import { load } from '@delurio/cli/graph';
import { Model } from '@delurio/cli/model';
import { readYaml } from '@delurio/cli/yaml';

import {
  advance,
  ALLOW_WRITES,
  at,
  CookieJar,
  coverageOf,
  filled,
  held,
  merged,
  mismatches,
  overRequest,
  ReplayError,
  reportOf,
  Secrets,
  storeOf,
  targetOf,
  unknownName,
} from './lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const REQUEST_SECONDS = 30;
/** SPEC.md §7: what a command may take where the binding does not say. */
const COMMAND_SECONDS = 180;
/** What a command may write, such as a request body over the server's limit. */
const COMMAND_BYTES = 16 * 1024 * 1024;

/** What a walk met that it should not have; its message goes to the report, masked. */
class WalkFailure extends Error {
  constructor(...problems) {
    super(problems.join('\n'));
    this.problems = problems;
  }
}

/** A binding with what it extends under it, its folders and files made absolute. */
export function readBinding(file) {
  const own = readYaml(readFileSync(file, 'utf8'));
  const here = (path) => resolve(dirname(file), path);
  if (own.root !== undefined) own.root = here(own.root);
  for (const source of Object.values(own.data ?? {})) {
    for (const kind of Object.keys(source)) source[kind] = here(source[kind]);
  }
  const { extends: base, ...rest } = own;
  return base === undefined ? rest : merged(readBinding(here(base)), rest);
}

/** Sends one request and reads its answer: a redirect is an answer, not followed. */
function send(url, { method = 'GET', headers = {}, body }) {
  return new Promise((answered, failed) => {
    const request = (url.protocol === 'https:' ? httpsRequest : httpRequest)(url, {
      method,
      headers,
      agent: false,
      signal: AbortSignal.timeout(REQUEST_SECONDS * 1000),
    });
    request.on('error', failed);
    request.on('response', (response) => {
      const chunks = [];
      response.on('error', failed);
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json;
        try {
          json = JSON.parse(text);
        } catch {
          // An answer that is no JSON has a text only.
        }
        answered({ status: response.statusCode, headers: response.headersDistinct, text, json });
      });
    });
    request.end(body);
  });
}

/** Runs a command with no shell, and gives what it wrote to its standard output. */
function run([command, ...args], { cwd, seconds }) {
  return new Promise((ended, failed) => {
    const options = {
      cwd,
      timeout: seconds * 1000,
      killSignal: 'SIGKILL',
      maxBuffer: COMMAND_BYTES,
    };
    execFile(command, args, options, (error, stdout, stderr) => {
      if (error === null) return ended(stdout);
      // Never the error's own message: it holds the whole command line.
      const why =
        error.killed && error.code === null
          ? `ran over ${seconds} seconds`
          : `failed (${error.code})`;
      return failed(new WalkFailure(`the command ${command} ${why}: ${stderr.trim()}`));
    });
  });
}

/** One walk's own values, cookies and last answer, and what its actions do. */
class Walk {
  #binding;
  #scenario;
  #target;
  #secrets;
  #jar = new CookieJar();
  #kept = new Map();
  #notKept = new Map();
  #id = randomUUID();
  answer;

  constructor({ binding, scenario, target, secrets }) {
    this.#binding = binding;
    this.#scenario = scenario;
    this.#target = target;
    this.#secrets = secrets;
  }

  fill(value) {
    return filled(value, (name) => this.#valueOf(name));
  }

  /** What `{name}` stands for, from the first that gives it (SPEC.md §7). */
  #valueOf(name) {
    const literal = (value) => ({ value, literal: true });
    if (name === 'walk') return literal(this.#id);
    if (this.#kept.has(name)) return literal(this.#kept.get(name));
    const [source, ...rest] = name.split('.');
    if (source === 'env') {
      const value = process.env[rest.join('.')];
      if (!value) throw new WalkFailure(`${rest.join('.')} is not set in the environment`);
      this.#secrets.add(value);
      return literal(value);
    }
    // The shared binding's address is a default for delurio: the run's own is QAUTH_BASE_URL.
    if (name === 'qauth') return literal(this.#target);
    const { vars, accounts = {}, apps } = this.#binding;
    const given = [this.#scenario.vars, { account: accounts[this.#scenario.as] }, vars, apps];
    for (const values of given) {
      const value = at(values, name);
      if (value !== undefined) return { value, literal: false };
    }
    const value = at(this.#data(source), rest.join('.'));
    if (value !== undefined) return literal(value);
    throw new WalkFailure(this.#notKept.get(name) ?? `nothing gives {${name}}`);
  }

  /** A source of the binding's `data`, read anew each time: a command may have written it. */
  #data(source) {
    const { json, dotenv } = this.#binding.data?.[source] ?? {};
    if (json !== undefined) return JSON.parse(readFileSync(json, 'utf8'));
    if (dotenv === undefined) return undefined;
    const values = parseEnv(readFileSync(dotenv, 'utf8'));
    for (const value of Object.values(values)) this.#secrets.add(value);
    return values;
  }

  #keep(keep = {}, from, read) {
    for (const [name, where] of Object.entries(keep)) {
      if (typeof where !== 'string') throw new ReplayError('keep: { css } is not supported');
      const value = read(where);
      if (value === undefined || value === null) {
        this.#kept.delete(name);
        this.#notKept.set(name, `{${name}}: ${from} had no ${where}`);
      } else {
        this.#kept.set(name, String(value));
        this.#secrets.addKept(value);
      }
    }
  }

  /** Does one action; `over` is the scenario's `request`, for the events' own. */
  async act(action, over) {
    const times = Number(this.fill(held('action', action).repeat ?? 1));
    if (!Number.isInteger(times) || times < 1) throw new ReplayError('repeat is no number from 1');
    for (let time = 0; time < times; time += 1) {
      if (action.request === undefined) await this.#run(action);
      else await this.#request(action, over);
    }
  }

  async #run({ run: command, expect, keep }) {
    const filledIn = this.fill(command).map(String);
    // A server's answer, such as a Location, must not become an option of the command.
    const option = filledIn.findIndex(
      (argument, index) => argument.startsWith('-') && !String(command[index]).startsWith('-')
    );
    if (option !== -1) {
      throw new WalkFailure(`${command[option]} would be an option of the command ${command[0]}`);
    }
    const stdout = await run(filledIn, {
      cwd: this.#binding.root,
      seconds: this.#binding.commands?.timeout ?? COMMAND_SECONDS,
    });
    const wanted = expect === undefined ? '' : this.fill(String(expect));
    if (!stdout.includes(wanted)) {
      throw new WalkFailure(`the output of ${command[0]} does not contain ${wanted}`);
    }
    this.#keep(keep, `the command ${command[0]}`, () => stdout.replace(/\r?\n$/, ''));
  }

  async #request({ request, keep }, over) {
    const { method, url, query, headers, form, json, body } = this.fill(
      held('request', overRequest(request, over))
    );
    const address = new URL(url.startsWith('/') ? `${this.#target}${url}` : url);
    const parameters = (map) =>
      Object.entries(map).flatMap(([name, value]) => [value].flat().map((one) => [name, one]));
    for (const [name, value] of parameters(query ?? {})) address.searchParams.append(name, value);

    const sent = new Map(
      Object.entries(headers ?? {}).map(([n, v]) => [n.toLowerCase(), String(v)])
    );
    const cookies = [sent.get('cookie'), this.#jar.header(address)].filter(Boolean);
    if (cookies.length > 0) sent.set('cookie', cookies.join('; '));
    let content = body;
    if (form !== undefined) content = new URLSearchParams(parameters(form)).toString();
    if (json !== undefined) content = JSON.stringify(json);
    const type = form === undefined ? 'application/json' : 'application/x-www-form-urlencoded';
    if (body === undefined && content !== undefined && !sent.has('content-type')) {
      sent.set('content-type', type);
    }

    const what = `${method ?? 'GET'} ${address.pathname}`;
    try {
      this.answer = await send(address, {
        method,
        headers: Object.fromEntries(sent),
        body: content,
      });
    } catch (error) {
      throw new WalkFailure(`${what} got no answer (${error.code ?? error.name})`);
    }
    this.#jar.take(address, this.answer.headers['set-cookie']);
    this.#keep(keep, `the answer to ${what}, ${this.answer.status},`, (where) =>
      this.#ofAnswer(where, address)
    );
  }

  #ofAnswer(where, address) {
    const { status, headers, json } = this.answer;
    const location = headers.location?.[0];
    const [kind, ...rest] = where.split('.');
    const name = rest.join('.');
    if (kind === 'status') return status;
    if (kind === 'header') return headers[name.toLowerCase()]?.join(', ');
    if (kind === 'cookie') return this.#jar.get(address, name);
    if (kind === 'body') return at(json, name);
    if (location === undefined || name === '') return location;
    return new URL(location, address).searchParams.get(rest.slice(1).join('.'));
  }
}

/** Walks one list of events from a scenario's start, and says which states it reached. */
async function walkOne({ graph, model, binding, name, scenario, events, target, secrets }) {
  const { flow } = graph;
  const walk = new Walk({ binding, scenario, target, secrets });
  const result = { scenario: name, events, states: [flow.initial], transitions: [] };
  // Whatever went wrong fails this walk alone: its teardown runs, and what it says is masked.
  const problemsOf = (error) =>
    (error.problems ?? [error.message]).map((problem) => secrets.mask(problem));
  try {
    for (const action of scenario.signIn === true ? (binding.signIn ?? []) : []) {
      await walk.act(action);
    }
    for (const action of scenario.setup ?? []) await walk.act(action);
    let here = { state: flow.initial, ctx: model.initials(scenario.given)[0] };
    for (const event of events) {
      for (const action of binding.events?.[event] ?? []) await walk.act(action, scenario.request);
      const { at: next, passed } = advance(model, here, event);
      for (const { state, taken } of passed) {
        result.states.push(state);
        result.transitions.push(taken);
        const bound = binding.states?.[state];
        for (const action of bound?.before ?? []) await walk.act(action);
        const response = merged(flow.states[state].response, bound?.response);
        if (response === undefined) continue;
        if (walk.answer === undefined) throw new WalkFailure(`${event} sent no request`);
        const problems = mismatches(walk.fill(held('response', response)), walk.answer);
        if (problems.length > 0) throw new WalkFailure(...problems);
      }
      for (const effect of passed.flatMap(({ effects }) => effects)) {
        for (const action of binding.effects?.[effect] ?? []) await walk.act(action);
      }
      here = next;
    }
  } catch (error) {
    result.failure = { state: result.states.at(-1), problems: problemsOf(error) };
  }
  for (const action of scenario.teardown ?? []) {
    try {
      await walk.act(action);
    } catch (error) {
      result.failure ??= { state: result.states.at(-1), problems: [] };
      result.failure.problems.push(...problemsOf(error).map((problem) => `teardown: ${problem}`));
    }
  }
  return result;
}

/** The flow and the binding of a folder, held to what this replay can do before anything is sent. */
function readFlow(folder) {
  const file = join(folder, 'binding.yaml');
  if (!existsSync(file)) throw new ReplayError(`${relative(ROOT, folder)} has no binding.yaml`);
  const graph = load(folder);
  const binding = readBinding(file);
  const { id } = graph.flow;
  if (binding.flow !== id) throw new ReplayError(`${file} binds ${binding.flow}, not ${id}`);
  if (existsSync(join(folder, 'ui.yaml'))) {
    throw new ReplayError(`${id} has screens, which a replay over HTTP does not open`);
  }
  const model = new Model(graph.flow);
  const unknown = unknownName(graph.flow, binding);
  if (unknown !== undefined) throw new ReplayError(`${id} has no ${unknown}`);
  for (const state of Object.values(binding.states ?? {})) held('state', state);
  const scenarios = Object.entries(binding.scenarios ?? {});
  for (const [name, scenario] of scenarios.filter(([, { skip }]) => skip === undefined)) {
    held('scenario', scenario);
    if (!scenario.walks?.length) throw new ReplayError(`${id}: ${name} lists no walks`);
    const starts = model.initials(scenario.given).length;
    if (starts !== 1) throw new ReplayError(`${id}: ${name} gives ${starts} starts, not one`);
    const unbound = scenario.walks.flat().find((event) => !binding.events?.[event]);
    if (unbound !== undefined) throw new ReplayError(`${id}: the event ${unbound} is not bound`);
  }
  if (!scenarios.some(([, { skip }]) => skip === undefined)) {
    throw new ReplayError(`${id} has no scenario to walk`);
  }
  return { graph, model, binding, scenarios };
}

async function replayFlow({ graph, model, binding, scenarios }, { target, out }) {
  const { flow } = graph;
  const folder = join(out, flow.id);
  // A report of an earlier run must not pass for this one's.
  rmSync(folder, { recursive: true, force: true });
  const walks = [];
  const skipped = {};
  for (const [name, scenario] of scenarios) {
    if (scenario.skip !== undefined) skipped[name] = scenario.skip;
    for (const events of scenario.walks ?? []) {
      const shared = { graph, model, binding, name, scenario, target, secrets };
      const walked = await walkOne({ ...shared, events });
      walks.push(walked);
      const { failure, states } = walked;
      console.log(`${failure ? 'FAIL' : 'ok  '} ${flow.id} ${name}: ${states.join(' → ')}`);
      for (const problem of failure?.problems ?? []) {
        console.log(`     at ${failure.state}: ${problem}`);
      }
    }
  }
  mkdirSync(folder, { recursive: true });
  const write = (name, value) =>
    writeFileSync(join(folder, name), `${JSON.stringify(value, null, 2)}\n`);
  writeFileSync(join(folder, 'replay.md'), reportOf(flow, target, walks, skipped));
  write('replay.json', { flow: flow.id, target, walks, skipped });
  write('coverage.json', coverageOf(flow, walks));
  return walks;
}

/** Every value given to a replay, whoever reads it: a command a binding runs has the environment too. */
const secrets = new Secrets();
for (const [name, value] of Object.entries(process.env)) {
  if (name.startsWith('QAUTH_GRAPH_') && name !== ALLOW_WRITES) secrets.add(value);
}

async function main() {
  const target = targetOf(process.env);
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { out: { type: 'string', default: 'dist/graph-replay' } },
  });
  if (positionals.length === 0) throw new ReplayError('name the flow folders to replay');
  const flows = positionals.map((folder) => readFlow(resolve(folder)));
  const out = resolve(values.out);
  console.log(`graph-replay: target ${target}`);
  for (const name of ['QAUTH_GRAPH_DATABASE_URL', 'QAUTH_GRAPH_REDIS_URL']) {
    if (process.env[name]) console.log(`graph-replay: ${name} is ${storeOf(process.env[name])}`);
  }
  const walks = [];
  for (const flow of flows) walks.push(...(await replayFlow(flow, { target, out })));
  const failed = walks.filter(({ failure }) => failure !== undefined).length;
  console.log(
    `graph-replay: ${flows.length} flow${flows.length === 1 ? '' : 's'}, ${walks.length} walks, ${failed} failed; reports in ${relative(process.cwd(), out)}`
  );
  return failed === 0 ? 0 : 1;
}

// Resolved, so that a checkout reached through a symlink runs too.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = await main();
  } catch (error) {
    // A defect of this script keeps its stack; what a run was given wrong is one line.
    const what = error instanceof ReplayError ? error.message : error.stack;
    console.error(`graph-replay: ${secrets.mask(what)}`);
    process.exitCode = 2;
  }
}

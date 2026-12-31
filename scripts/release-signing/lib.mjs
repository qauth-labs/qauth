/**
 * The jobs that sign a release (#1858): a job with `id-token: write` can sign
 * anything in QAuth's name, so what else it runs is limited here.
 *
 * It is a list of what such a job may do, not of what it may not: the actions
 * and the commands that fetch a file, check its digest, sign and attest. A
 * checkout, a build, an install, and whatever nobody has thought of yet, are
 * not on it.
 *
 * A workflow is read line by line, not parsed as YAML, in the one form the
 * release workflows are written in. The keys of the workflow and of every job,
 * and every line of a signing job's steps, are refused where they cannot be
 * read that way and not passed over, so another spelling (a flow mapping, a
 * quoted key, an anchor, another indent) hides neither a job nor a step.
 */

import { workflowReferences } from '../action-refs/lib.mjs';

/** The workflows a release tag starts. */
export const RELEASE_WORKFLOWS = [
  'release-images.yml',
  'release-npm.yml',
  'crypto-native.yml',
];

/** What a signing job may use. */
const ACTIONS = [
  'actions/download-artifact',
  'docker/login-action',
  'sigstore/cosign-installer',
  'actions/attest-build-provenance',
  'actions/attest-sbom',
];

/** What a signing job may run, each command on one line. */
const COMMANDS = [
  /^set -euo pipefail$/,
  /^\[\[ .* \]\]$/,
  /^exit \d+$/,
  // To the log, an output or the summary: `$GITHUB_PATH` or `$GITHUB_ENV` could
  // put another program in the place of the one that signs.
  /^echo(?: [^>]*)?(?:>> "\$GITHUB_(?:OUTPUT|STEP_SUMMARY)")?$/,
  /^sha256sum --check /,
  /^cosign (?:sign|verify) /,
  /^gh attestation verify /,
];

/**
 * The one exception: npm takes the packages from the job that has the
 * identity, so that job installs the npm version that can stage them.
 */
const EXCEPTIONS = [
  {
    workflow: 'release-npm.yml',
    job: 'publish',
    actions: ['actions/setup-node'],
    commands: [
      /^npm install --global npm@\d+\.\d+\.\d+$/,
      /^npm stage publish \.\/\*\.tgz /,
    ],
  },
];

/** The keys a signing job may have. `uses`, `container` and `services` bring code of their own. */
const JOB_KEYS = [
  'name',
  'needs',
  'if',
  'runs-on',
  'timeout-minutes',
  'environment',
  'concurrency',
  'permissions',
  'strategy',
  'outputs',
  'env',
  'steps',
];

/** The keys its steps may have. `shell` is not one: a script is read as bash. */
const STEP_KEYS = [
  'id',
  'name',
  'if',
  'uses',
  'with',
  'env',
  'run',
  'working-directory',
  'timeout-minutes',
];

/** A version of cosign that is downloaded; the installer builds any other from its source. */
const COSIGN_RELEASE = /^v\d+\.\d+\.\d+$/;

const isBlank = (line) => /^\s*(?:#.*)?$/.test(line);
const indentOf = (line) => /^ */.exec(line)[0].length;

/** `lines` cut before each line that `starts` a part; what is before the first is dropped. */
function partsOf(lines, starts) {
  const parts = [];
  for (const line of lines) {
    if (starts(line)) parts.push([line]);
    else parts.at(-1)?.push(line);
  }
  return parts;
}

/** The part of `workflow` below the top-level key `name`. */
function section(workflow, name) {
  const parts = partsOf(
    workflow.split(/\r?\n/),
    (line) => /^\S/.test(line) && !isBlank(line)
  );
  return parts.find(([line]) => line.startsWith(`${name}:`));
}

/** Every job of a workflow, with its lines. A comment ends no job. */
function jobsOf(workflow) {
  const [, ...lines] = section(workflow, 'jobs') ?? [];
  return partsOf(lines, (line) => indentOf(line) === 2 && !isBlank(line)).map(
    ([key, ...body]) => ({
      name: /^ {2}([\w-]+):$/.exec(key)?.[1] ?? key.trim(),
      body,
    })
  );
}

/** The part of a job's lines below its key `name`, with the key's own line. */
const jobKey = (body, name) =>
  partsOf(body, (line) => indentOf(line) === 4 && !isBlank(line)).find(
    ([line]) => line.startsWith(`    ${name}:`)
  );

/**
 * What a job's `permissions` say of the identity token: that it may sign, that
 * it may not, or `undefined` when they are not written one per line.
 */
function maySign(body) {
  const permissions = jobKey(body, 'permissions');
  if (permissions === undefined) return false;
  const [key, ...lines] = permissions;
  const granted = lines.filter((line) => !isBlank(line));
  if (key === '    permissions: {}')
    return granted.length > 0 ? undefined : false;
  if (key !== '    permissions:') return undefined;
  if (!granted.every((line) => /^ {6}[\w-]+: \w+(?: +#.*)?$/.test(line)))
    return undefined;
  return granted.some((line) => /^ {6}id-token: write\b/.test(line));
}

/**
 * The commands of a bash script, each on one line and without the shell's own
 * words before it (`if`, `then`, `!`).
 *
 * @returns {string[] | undefined} `undefined` when it holds what this cannot
 *   follow: a workflow expression, whose value becomes part of the script, a
 *   substitution inside a string, a here-document, an open quote
 */
export function commandsOf(script) {
  if (script.includes('${{')) return undefined;
  const commands = [''];
  let quote = '';
  for (let index = 0; index < script.length; index += 1) {
    const char = script[index];
    const next = script[index + 1] ?? '';
    if (char === '\\' && quote !== "'") {
      commands.push(commands.pop() + (next === '\n' ? ' ' : char + next));
      index += 1;
      continue;
    }
    if (quote !== '') {
      if (quote === '"' && (char === '`' || (char === '$' && next === '(')))
        return undefined;
      if (char === quote) quote = '';
    } else if (char === '"' || char === "'") {
      // `$'…'` has escapes of its own.
      if (script[index - 1] === '$') return undefined;
      quote = char;
    } else if (char === '<' && next === '<') {
      return undefined;
    } else if (char === '#' && /(?:^|\s)$/.test(commands.at(-1))) {
      const end = script.indexOf('\n', index);
      index = end === -1 ? script.length : end - 1;
      continue;
    } else if ('\n;&|()`'.includes(char)) {
      commands.push('');
      continue;
    }
    commands.push(commands.pop() + char);
  }
  if (quote !== '') return undefined;
  return commands
    .map((command) =>
      command
        .trim()
        .replace(/\s+/g, ' ')
        .replace(/^(?:(?:if|then|elif|else|fi|!|\{)(?: |$))+/, '')
        // The end of a group, with the file its output goes to.
        .replace(/^\}(?: >>? ?"\$\w+")?$/, '')
    )
    .filter((command) => command !== '');
}

/** The keys of one step, each with its value: the rest of the line and the lines below it. */
function stepKeys(lines) {
  const own = [lines[0].replace(/^ {6}- /, '        '), ...lines.slice(1)];
  return partsOf(own, (line) => indentOf(line) === 8 && !isBlank(line)).map(
    ([line, ...below]) => {
      const [, key, rest] = /^ {8}([\w-]+):(?: +(.*))?$/.exec(line) ?? [];
      return { key: key ?? line.trim(), rest: rest ?? '', below };
    }
  );
}

/** The script of a `run`: a literal block, or the plain text beside the key. */
function scriptOf({ rest, below }) {
  if (rest === '|') return below.join('\n');
  if (/^[\w$./]/.test(rest) && below.every(isBlank)) return rest;
  return undefined;
}

/**
 * The lines of a workflow that hide what this module looks for: a key of the
 * workflow or of a job, whatever job it is, that is not written plainly at its
 * own depth.
 */
function unreadableLines(workflow) {
  const lines = workflow.split(/\r?\n/).filter((line) => !isBlank(line));
  const unreadable = lines.filter(
    (line) => indentOf(line) < 2 && !/^[\w-]+:(?: |$)/.test(line)
  );
  const [, ...jobs] = (section(workflow, 'jobs') ?? []).filter(
    (line) => !isBlank(line)
  );
  let depth = 0;
  for (const line of jobs) {
    const indent = indentOf(line);
    const plain =
      indent === 2
        ? /^ {2}[\w-]+:$/.test(line)
        : indent === 4
          ? /^ {4}[\w-]+:(?: |$)/.test(line)
          : // Deeper lines belong to a key of the job.
            indent > 4 && depth >= 4;
    if (!plain) unreadable.push(line);
    depth = indent;
  }
  return unreadable;
}

/** What is wrong with one job that has the identity. */
function jobProblems(workflow, name, body) {
  const exception = EXCEPTIONS.find(
    (one) => one.workflow === workflow && one.job === name
  );
  const actions = [...ACTIONS, ...(exception?.actions ?? [])];
  const commands = [...COMMANDS, ...(exception?.commands ?? [])];
  const problems = [];

  for (const line of body) {
    if (isBlank(line) || indentOf(line) > 4) continue;
    const key = /^ {4}([\w-]+):/.exec(line)?.[1] ?? line.trim();
    if (!JOB_KEYS.includes(key)) problems.push(`has \`${key}\``);
  }

  const [stepsKey, ...lines] = jobKey(body, 'steps') ?? [];
  const isStep = (line) => /^ {6}- \S/.test(line);
  const steps = partsOf(lines, isStep);
  const written = lines.filter((line) => !isBlank(line));
  if (
    stepsKey !== '    steps:' ||
    !isStep(written[0] ?? '') ||
    written.some((line) => indentOf(line) < 8 && !isStep(line))
  )
    problems.push('has steps that cannot be read');

  for (const step of steps) {
    for (const entry of stepKeys(step)) {
      if (!STEP_KEYS.includes(entry.key))
        problems.push(`has a step with \`${entry.key}\``);
      if (entry.key === 'uses') {
        const [{ uses, problem }] = workflowReferences(`uses: ${entry.rest}`);
        const action = uses.replace(/@.*$/, '');
        if (problem !== null || !actions.includes(action))
          problems.push(`uses ${uses}`);
      }
      if (entry.key === 'with') {
        if (entry.rest !== '')
          problems.push('has a `with` that cannot be read');
        for (const line of entry.below) {
          const release = /cosign-release["']?\s*:\s*(.*)$/.exec(line)?.[1];
          if (release !== undefined && !COSIGN_RELEASE.test(release))
            problems.push(`installs cosign ${release}, which is no release`);
        }
      }
      if (entry.key === 'run') {
        const ran = commandsOf(scriptOf(entry) ?? '"');
        if (ran === undefined)
          problems.push('has a script that cannot be read');
        for (const command of ran ?? []) {
          if (!commands.some((allowed) => allowed.test(command)))
            problems.push(`runs \`${command}\``);
        }
      }
    }
  }
  return problems;
}

/** The jobs of a workflow that have the signing identity. */
export const signingJobs = (workflow) =>
  jobsOf(workflow)
    .filter(({ body }) => maySign(body) === true)
    .map(({ name }) => name);

/**
 * What the signing jobs of a release workflow do besides signing.
 *
 * @param {string} name the workflow's file name
 * @param {string} workflow the file's contents
 * @returns {string[]} one line per problem; empty when they only sign
 */
export function signingProblems(name, workflow) {
  const problems = unreadableLines(workflow).map(
    (line) => `the line \`${line.trim()}\` cannot be read`
  );
  // A job with no `permissions` of its own takes the workflow's.
  if (section(workflow, 'permissions')?.[0] !== 'permissions: {}')
    problems.push('the workflow itself must have `permissions: {}`');
  if (section(workflow, 'defaults') !== undefined)
    problems.push(
      'the workflow sets `defaults`, which change how a script runs'
    );

  const jobs = jobsOf(workflow);
  if (jobs.length === 0) problems.push('the workflow has no job');
  for (const { name: job, body } of jobs) {
    const signs = maySign(body);
    if (signs === undefined)
      problems.push(`the permissions of ${job} cannot be read`);
    if (signs === true) {
      problems.push(
        ...jobProblems(name, job, body).map(
          (problem) => `the signing job ${job} ${problem}`
        )
      );
    }
  }
  return problems;
}

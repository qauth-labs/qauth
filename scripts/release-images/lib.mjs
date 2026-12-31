/**
 * The rules `check.mjs` holds the image release and its docs page to (#1513).
 * Pure: it takes the two texts and answers the problems.
 */

/** Every published image's name starts with this. */
export const REGISTRY = 'ghcr.io/qauth-labs/qauth/';

/** The jobs of the workflow whose matrix lists every image. */
export const MATRIX_JOBS = ['dry-run', 'publish', 'sbom', 'sign', 'verify'];

/** The jobs that hand on one value per image, and the step it comes from. */
export const OUTPUT_JOBS = {
  publish: 'digest',
  sbom: 'sha256',
  sign: 'digest',
};

/** The job that signs each pushed digest and attaches its attestations. */
export const SIGN_JOB = 'sign';

/** The jobs that use the images, so they wait for the signature and take its digests. */
export const DIGEST_JOBS = ['verify', 'deployment', 'scan', 'tag'];

/** The jobs that sign and check the pushed digests, which the tag job waits for. */
export const CHECK_JOBS = [SIGN_JOB, 'verify', 'deployment', 'scan'];

/** The part of `workflow` that is the job `name`, or `undefined`. */
function jobOf(workflow, name) {
  const lines = workflow.split('\n');
  const start = lines.indexOf(`  ${name}:`);
  if (start === -1) return undefined;
  const end = lines.findIndex(
    (line, index) => index > start && /^ {2}\S/.test(line)
  );
  return lines.slice(start, end === -1 ? undefined : end).join('\n');
}

/** The names of a job's `matrix.image`, a block list; empty when it has none. */
export function matrixImages(workflow, job) {
  const list = /^ {6}matrix:\n {8}image:\n((?: {10}- [\w.-]+\n)+)/m.exec(
    `${jobOf(workflow, job) ?? ''}\n`
  );
  return (list?.[1] ?? '')
    .split('\n')
    .map((line) => line.replace(/^ {10}- /, ''))
    .filter((name) => name !== '');
}

/** The images a job hands on a value of: the names of its `outputs`, each with its value. */
export function jobOutputs(workflow, job) {
  const outputs = /^ {4}outputs:\n((?: {6}[\w-]+: .*\n)+)/m.exec(
    `${jobOf(workflow, job) ?? ''}\n`
  );
  return [...(outputs?.[1] ?? '').matchAll(/^ {6}([\w-]+): (.*)$/gm)].map(
    ([, name, value]) => ({
      name,
      value,
    })
  );
}

/** The jobs a job waits for: its `needs`, one name or a list on one line. */
export function neededJobs(workflow, job) {
  const needs = /^ {4}needs: (?:\[(.*)\]|([\w-]+))$/m.exec(
    jobOf(workflow, job) ?? ''
  );
  return (needs?.[1] ?? needs?.[2] ?? '')
    .split(',')
    .map((name) => name.trim())
    .filter((name) => name !== '');
}

/** A job's `if`, on one line; empty when it has none. */
export function jobCondition(workflow, job) {
  const condition = /^ {4}if: (?:>-\n((?: {6}.*\n)+)|(.*)\n)/m.exec(
    `${jobOf(workflow, job) ?? ''}\n`
  );
  return (condition?.[1] ?? condition?.[2] ?? '').trim().replace(/\s+/g, ' ');
}

/** The images of the docs page's table: each row that starts with an image's name. */
export function documentedImages(page) {
  return [
    ...page.matchAll(/^\| `ghcr\.io\/qauth-labs\/qauth\/([\w.-]+)`/gm),
  ].map(([, name]) => name);
}

/** `text` on one line: continued lines joined, each run of spaces one space. */
const oneLine = (text) =>
  text
    .replace(/\\\n/g, ' ')
    .replace(/[^\S\n]+/g, ' ')
    .replace(/^ /gm, '');

/**
 * The commands of the docs page that verify an image, with the workflow's
 * variables for its placeholders: `$REF` for the image's reference and
 * `$VERSION` for the version.
 */
export function documentedCommands(page) {
  return [...page.matchAll(/^```bash\n([\s\S]*?)^```$/gm)]
    .flatMap(([, block]) => oneLine(block).split('\n'))
    .filter((line) =>
      /^(cosign verify|gh attestation verify oci:\/\/)/.test(line)
    )
    .map((line) =>
      line
        .replace(
          /ghcr\.io\/qauth-labs\/qauth\/[\w.-]+@sha256:<digest>/,
          () => '$REF'
        )
        .replaceAll('<version>', () => '$VERSION')
        .trim()
    );
}

const sameNames = (one, other) =>
  Array.from(one, String).sort().join() ===
  Array.from(other, String).sort().join();
const listed = (names) => (names.length === 0 ? 'none' : names.join(', '));

/**
 * What is wrong between the workflow and the page; empty when they agree.
 *
 * @param {string} workflow
 * @param {string} page
 * @returns {string[]}
 */
export function releaseImageProblems(workflow, page) {
  const problems = [];
  const documented = documentedImages(page);
  if (documented.length === 0)
    problems.push(`the docs page lists no ${REGISTRY} image`);

  for (const job of MATRIX_JOBS) {
    const images = matrixImages(workflow, job);
    if (!sameNames(images, documented)) {
      problems.push(
        `the ${job} job builds ${listed(images)}, and the docs page lists ${listed(documented)}`
      );
    }
  }

  for (const [job, step] of Object.entries(OUTPUT_JOBS)) {
    const outputs = jobOutputs(workflow, job);
    const names = outputs.map(({ name }) => name);
    if (!sameNames(names, documented)) {
      problems.push(
        `the ${job} job hands on the digests of ${listed(names)}, and the docs page lists ${listed(documented)}`
      );
    }
    for (const { name, value } of outputs) {
      if (value !== `\${{ steps.${step}.outputs.${name} }}`) {
        problems.push(
          `the ${job} job's output ${name} is not that image's digest: ${value}`
        );
      }
    }
  }

  for (const job of DIGEST_JOBS) {
    if (!neededJobs(workflow, job).includes(SIGN_JOB))
      problems.push(`the ${job} job does not wait for the ${SIGN_JOB} job`);
    if (/\bneeds\.publish\b/.test(jobOf(workflow, job) ?? '')) {
      problems.push(
        `the ${job} job reads the publish job, whose digests are not signed yet`
      );
    }
  }

  const needed = neededJobs(workflow, 'tag');
  for (const job of CHECK_JOBS) {
    // The loop above has said it of the sign job.
    if (job !== SIGN_JOB && !needed.includes(job))
      problems.push(`the tag job does not wait for the ${job} job`);
  }

  const commands = documentedCommands(page);
  // Without the quotes the workflow puts around its variables.
  const run = oneLine(jobOf(workflow, 'verify') ?? '')
    .replaceAll('"', '')
    .split('\n');
  if (commands.length === 0)
    problems.push('the docs page has no command that verifies an image');
  for (const command of commands) {
    if (!run.some((line) => line.trim() === command)) {
      problems.push(
        `the verify job does not run the docs page's command: ${command}`
      );
    }
  }
  return problems;
}

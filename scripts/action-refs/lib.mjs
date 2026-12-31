/**
 * Pinned action references (#796, #1553, #1862): every `uses:` in a workflow
 * names an exact release or a full commit SHA, or a Docker image by its digest.
 * `check.mjs` is the CLI that reads the
 * workflow directory and reports; this module holds the rules, so the tests
 * drive them on strings.
 *
 * What pins the code is `actions.lock`, beside the workflows: it holds the
 * commit of every action a workflow uses, the runner runs that commit, and the
 * `actionlint` job of ci.yml refuses a workflow the file does not match. The
 * reference says which release that is, so it has to be one that does not move:
 * an exact version (`actions/checkout@v7.0.1`), with a path before it where the
 * publisher tags so (`@verify/v0.5.1`). A major or minor tag (`@v7`, `@v7.1`)
 * moves with every release, a branch with every push, and `latest` or no ref at
 * all is whatever was published last, so none of them says which code the
 * lockfile holds. A publisher without version tags is named by the full commit
 * SHA, with a comment that says what it is.
 *
 * A Docker image is not in the lockfile, and every tag of one can be pushed
 * again, an exact version too, so it must name its sha256 digest
 * (`docker://image@sha256:…`), like every other image of the repository
 * (`scripts/image-refs`). A tag before the digest is allowed. An action or
 * workflow of this repository names no ref: `$/path` is read at the commit the
 * calling workflow runs from, `./path` from the job's checkout. The workflows
 * use `$/path`; zizmor refuses the other (.github/workflows/ci.yml,
 * `actionlint`).
 *
 * The workflow is read line by line, not parsed as YAML: a line whose key is
 * `uses` must carry one reference, plain or quoted, with at most a comment
 * after it. A `uses:` line that cannot be read that way is refused rather than
 * skipped, and so is any other line with a `uses` key on it (a flow mapping
 * `- { uses: … }`, a quoted key `"uses":`), so an unusual spelling cannot hide
 * a reference. This fails closed: an action input named `uses` under `with:`,
 * or a `uses:` line inside a `run:` script, is refused too.
 *
 * Zero runtime dependencies — no imports at all.
 */

const EXACT_RELEASE = /^(?:[\w.-]+\/)*v\d+\.\d+\.\d+$/;
const COMMIT_SHA = /^[0-9a-f]{40}$/;
const MOVING_TAG = /^v\d+(?:\.\d+)?$/;
const HEX = /^[0-9a-f]{7,40}$/i;
const DOCKER_PREFIX = 'docker://';
const SAME_REPOSITORY = /^[.$]\//;
const DOCKER_DIGEST = /@sha256:[0-9a-f]{64}$/;

/** A `uses` key, alone or as the first key of a list item; group 1 is the rest of the line. */
const USES_KEY = /^\s*(?:-\s+)?uses\s*:(\s.*)?$/;
/** A `uses` key anywhere else on a line: in a flow mapping, quoted, or after an anchor or tag. */
const USES_ELSEWHERE = /(?:^|[\s{,?])["']?uses["']?\s*:(?:\s|$)/;

const PIN = 'name an exact release (@v1.2.3) or a full commit SHA';
const PIN_IMAGE = 'pin the image by its digest (image@sha256:<64 hex digits>)';
const UNREADABLE =
  'cannot be read as one plain or quoted reference on this line';

/**
 * What is wrong with one `uses:` reference, or `null` when it is pinned.
 *
 * @param {string} reference the value of a `uses:` key
 * @returns {string | null} the problem, worded to follow the reference
 */
export function referenceProblem(reference) {
  if (SAME_REPOSITORY.test(reference)) return null;
  if (reference.startsWith(DOCKER_PREFIX)) {
    return imageProblem(reference.slice(DOCKER_PREFIX.length));
  }

  const at = reference.lastIndexOf('@');
  const ref = at === -1 ? '' : reference.slice(at + 1);
  if (EXACT_RELEASE.test(ref) || COMMIT_SHA.test(ref)) return null;
  if (ref === '') return `names no ref; ${PIN}`;
  if (ref === 'latest')
    return `names "latest", which moves with every release; ${PIN}`;
  if (MOVING_TAG.test(ref)) {
    return `names ${ref}, which moves with every release under it; ${PIN}`;
  }
  if (HEX.test(ref)) {
    return 'names an abbreviated or upper-case commit SHA; pin the full 40-character lower-case SHA';
  }
  return `names "${ref}", which is neither an exact release nor a full commit SHA (a branch moves with every push); ${PIN}`;
}

/** What is wrong with a `docker://` image, or `null` when it is pinned. */
function imageProblem(image) {
  if (DOCKER_DIGEST.test(image)) return null;
  if (image.includes('@')) {
    return `names a digest that is not sha256 and 64 lower-case hex digits; ${PIN_IMAGE}`;
  }
  // The tag follows the last colon of the last path segment; a colon before
  // that belongs to a registry's port.
  const name = image.slice(image.lastIndexOf('/') + 1);
  const colon = name.lastIndexOf(':');
  const tag = colon === -1 ? '' : name.slice(colon + 1);
  if (tag === '')
    return `names no image tag, which means "latest"; ${PIN_IMAGE}`;
  return `names the image tag "${tag}", which can be pushed again; ${PIN_IMAGE}`;
}

/**
 * The single reference a `uses:` line carries, or `null` when the rest of the
 * line is not one plain or quoted value with at most a comment after it.
 */
function readReference(rest) {
  const text = rest.trim();
  if (text === '' || text.startsWith('#')) return null;

  let value;
  let after;
  if (text.startsWith("'") || text.startsWith('"')) {
    const end = text.indexOf(text[0], 1);
    if (end === -1) return null;
    value = text.slice(1, end);
    after = text.slice(end + 1);
  } else {
    // In a plain YAML value a comment starts at a `#` after whitespace.
    const comment = text.search(/\s#/);
    value = comment === -1 ? text : text.slice(0, comment);
    after = comment === -1 ? '' : text.slice(comment);
  }
  after = after.trim();
  if (after !== '' && !after.startsWith('#')) return null;
  value = value.trim();
  return value === '' ? null : value;
}

/**
 * Every `uses:` line of one workflow, with what is wrong with it.
 *
 * @param {string} text the workflow file's contents
 * @returns {{ line: number, uses: string, problem: string | null }[]} in file
 *   order; `line` counts from 1, and `uses` is the reference, or the whole
 *   trimmed line when it cannot be read
 */
export function workflowReferences(text) {
  const references = [];
  for (const [index, content] of text.split(/\r?\n/).entries()) {
    const match = USES_KEY.exec(content);
    if (match === null) {
      // Only the text before a comment: `name: Build # uses: x@main` has no key.
      if (USES_ELSEWHERE.test(content.split(/(?:^|\s)#/, 1)[0])) {
        references.push({
          line: index + 1,
          uses: content.trim(),
          problem: UNREADABLE,
        });
      }
      continue;
    }
    const reference = readReference(match[1] ?? '');
    if (reference === null) {
      references.push({
        line: index + 1,
        uses: content.trim(),
        problem: UNREADABLE,
      });
    } else {
      references.push({
        line: index + 1,
        uses: reference,
        problem: referenceProblem(reference),
      });
    }
  }
  return references;
}

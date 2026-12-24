/**
 * The scan of the release's images (#1546): which images a run scans, and
 * what of the scanner's report counts. `plan.mjs` and `report.mjs` are the
 * CLIs that image-scan.yml runs; this module holds the rules, so the tests
 * drive them on strings.
 *
 * The scanner is Grype and the report is its JSON (`-o json`). A finding is
 * reported when the image adds the package to its base image, or when a newer
 * version fixes it. What is left is a finding of the base image that no
 * version fixes: nobody can act on it here, and a list of those hides the
 * ones somebody can. A critical finding with a fix stops the release, wherever
 * the package comes from, since the base image is pinned by a digest that this
 * repository moves.
 *
 * A report that does not have the shape below is refused rather than read in
 * part, so a change in Grype's output fails the scan and does not pass an
 * image nobody looked at.
 */

import { code, link, ReportError, text } from '../dependency-audit/lib.mjs';
import { documentedImages, REGISTRY } from '../release-images/lib.mjs';

export { ReportError };

/** Every severity Grype gives, most severe first. */
export const SEVERITIES = Object.freeze([
  'Critical',
  'High',
  'Medium',
  'Low',
  'Negligible',
  'Unknown',
]);

/**
 * Every state of a fix Grype gives; only `fixed` names a version to move to.
 * It leaves the state empty where a source says nothing of a fix, which its
 * own rules read as `unknown`.
 */
const FIX_STATES = Object.freeze(['fixed', 'not-fixed', 'wont-fix', 'unknown', '']);

const DIGEST = /^sha256:[0-9a-f]{64}$/;
const VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isString = (value) => typeof value === 'string' && value.length > 0;

/** Grype is written in Go, whose JSON gives an empty list as `null` too. */
const listOf = (value) => (value === null ? [] : value);

/** The images of a docs page's table; a page that lists none is refused. */
function imagesOf(page) {
  const images = documentedImages(page);
  if (images.length === 0) throw new Error(`the docs page lists no ${REGISTRY} image`);
  return images;
}

/**
 * The images a release has just pushed, by digest. Every image the page lists
 * needs its digest, so an image that was not handed on cannot go unscanned.
 *
 * @param {string} page the docs page that lists the published images
 * @param {string} digests the publish job's outputs, as JSON: image to digest
 * @returns {{ image: string, ref: string }[]}
 */
export function pushedImages(page, digests) {
  let byImage;
  try {
    byImage = JSON.parse(digests);
  } catch {
    throw new Error('the digests are not JSON');
  }
  if (!isRecord(byImage)) throw new Error('the digests are not a JSON object');

  const images = imagesOf(page);
  const unlisted = Object.keys(byImage).filter((image) => !images.includes(image));
  if (unlisted.length > 0) {
    throw new Error(`the docs page does not list ${unlisted.join(', ')}`);
  }
  return images.map((image) => {
    const digest = Object.hasOwn(byImage, image) ? byImage[image] : undefined;
    if (!isString(digest) || !DIGEST.test(digest)) throw new Error(`${image} has no digest`);
    return { image, ref: `${REGISTRY}${image}@${digest}` };
  });
}

/**
 * The images of a published release, by the tag that never moves.
 *
 * @param {string} page the docs page as that release has it
 * @param {string} version X.Y.Z
 * @returns {{ image: string, ref: string }[]}
 */
export function releasedImages(page, version) {
  if (!VERSION.test(version)) throw new Error(`${version} is not a release version (X.Y.Z)`);
  return imagesOf(page).map((image) => ({ image, ref: `${REGISTRY}${image}:${version}` }));
}

/**
 * How many of an image's layers its base image brought: those up to the last
 * entry of the history that ends a base image and comes before the image's own
 * layers. An official base image ends in a CMD. A distroless one (#1550) sets
 * none, and is the only one whose layers Bazel writes. 0 when the history has
 * neither, so that everything counts as added.
 *
 * @param {{ created_by?: string, empty_layer?: boolean }[]} history
 */
export function baseLayerCount(history) {
  const lastLayer = history.findLastIndex((entry) => entry.empty_layer !== true);
  const end = history.findLastIndex(
    ({ created_by: createdBy = '', empty_layer: isEmpty }, index) =>
      index < lastLayer &&
      (isEmpty === true
        ? /^(?:\/bin\/sh -c #\(nop\) +)?CMD\b/.test(createdBy)
        : /^bazel build\b/.test(createdBy))
  );
  return history.slice(0, end + 1).filter((entry) => entry.empty_layer !== true).length;
}

/** The digests of the layers the base image brought. */
function baseLayers(target) {
  let config;
  try {
    config = JSON.parse(Buffer.from(target.config, 'base64').toString('utf8'));
  } catch {
    throw new ReportError('has an image configuration that is not JSON');
  }
  if (!isRecord(config) || !Array.isArray(config.history) || !config.history.every(isRecord)) {
    throw new ReportError('has an image configuration with no history');
  }
  const layers = config.history.filter((entry) => entry.empty_layer !== true).length;
  if (layers !== target.layers.length) {
    throw new ReportError('has an image whose history does not match its layers');
  }
  return new Set(
    target.layers.slice(0, baseLayerCount(config.history)).map(({ digest }) => digest)
  );
}

/**
 * The finding's own severity. Where the source that matched gives none, as a
 * distribution's advisory may not, the highest that a related record gives.
 */
function severityOf(match) {
  const known = (record) => {
    const severity = record.severity ?? 'Unknown';
    if (!SEVERITIES.includes(severity)) {
      throw new ReportError(`has a finding with an unknown severity: ${severity}`);
    }
    return severity;
  };
  const own = known(match.vulnerability);
  if (own !== 'Unknown') return own;
  const related = match.relatedVulnerabilities.map(known);
  return SEVERITIES.find((severity) => related.includes(severity)) ?? 'Unknown';
}

function readFinding(match, base) {
  if (!isRecord(match) || !isRecord(match.vulnerability) || !isRecord(match.artifact)) {
    throw new ReportError('has a finding that is not a vulnerability and its package');
  }
  const { vulnerability, artifact, relatedVulnerabilities } = match;
  if (!isString(vulnerability.id)) throw new ReportError('has a finding with no id');
  if (!Array.isArray(relatedVulnerabilities) || !relatedVulnerabilities.every(isRecord)) {
    throw new ReportError(`has no related vulnerabilities for ${vulnerability.id}`);
  }
  if (!isRecord(vulnerability.fix) || !FIX_STATES.includes(vulnerability.fix.state)) {
    throw new ReportError(`has an unknown state of the fix for ${vulnerability.id}`);
  }
  const versions = listOf(vulnerability.fix.versions);
  if (!Array.isArray(versions) || !versions.every((version) => typeof version === 'string')) {
    throw new ReportError(`has no list of fixed versions for ${vulnerability.id}`);
  }
  if (!isString(artifact.name) || typeof artifact.version !== 'string') {
    throw new ReportError(`has no package name and version for ${vulnerability.id}`);
  }
  const locations = listOf(artifact.locations);
  if (!Array.isArray(locations) || !locations.every(isRecord)) {
    throw new ReportError(`has no package locations for ${vulnerability.id}`);
  }

  return {
    id: vulnerability.id,
    url: isString(vulnerability.dataSource) ? vulnerability.dataSource : '',
    severity: severityOf(match),
    packageName: artifact.name,
    version: artifact.version,
    path: isString(locations[0]?.path) ? locations[0].path : '',
    isFixable: vulnerability.fix.state === 'fixed',
    fixedIn: versions.filter(isString),
    // A package seen anywhere outside the base image is one the image adds.
    isInBase: locations.length > 0 && locations.every(({ layerID }) => base.has(layerID)),
  };
}

/**
 * Read the JSON Grype printed for an image.
 *
 * @param {string} json
 * @returns {{
 *   image: string,
 *   digest: string,
 *   findings: Finding[],
 *   ignored: Finding[],
 * }} the findings, and those an ignore rule took out, most severe first
 * @throws {ReportError} when it is not a report on an image
 *
 * @typedef {{
 *   id: string,
 *   url: string,
 *   severity: string,
 *   packageName: string,
 *   version: string,
 *   path: string,
 *   isFixable: boolean,
 *   fixedIn: string[],
 *   isInBase: boolean,
 * }} Finding
 */
export function parseReport(json) {
  let report;
  try {
    report = JSON.parse(json);
  } catch {
    throw new ReportError('is not JSON');
  }
  if (!isRecord(report)) throw new ReportError('is not a JSON object');
  if (!Array.isArray(report.matches)) throw new ReportError('has no "matches" list');
  const target = report.source?.target;
  if (report.source?.type !== 'image' || !isRecord(target)) {
    throw new ReportError('is not a report on an image');
  }
  if (!isString(target.userInput) || !DIGEST.test(target.manifestDigest)) {
    throw new ReportError('does not name its image and digest');
  }
  if (
    !Array.isArray(target.layers) ||
    target.layers.length === 0 ||
    !target.layers.every((layer) => isRecord(layer) && isString(layer.digest))
  ) {
    throw new ReportError('has no list of image layers');
  }

  // Grype leaves the member out when no rule applied.
  const ignoredMatches = report.ignoredMatches ?? [];
  if (!Array.isArray(ignoredMatches)) throw new ReportError('has no list of ignored matches');

  const base = baseLayers(target);
  const read = (matches) => matches.map((match) => readFinding(match, base)).sort(compareFindings);
  return {
    image: target.userInput,
    digest: target.manifestDigest,
    findings: read(report.matches),
    ignored: read(ignoredMatches),
  };
}

function compareFindings(a, b) {
  const bySeverity = SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
  if (bySeverity !== 0) return bySeverity;
  if (a.isFixable !== b.isFixable) return a.isFixable ? -1 : 1;
  const byText = (one, other) => (one === other ? 0 : one < other ? -1 : 1);
  return byText(a.packageName, b.packageName) || byText(a.id, b.id) || byText(a.path, b.path);
}

/** Whether somebody can act on the finding here: the image adds it, or a version fixes it. */
export const isReported = (finding) => finding.isFixable || !finding.isInBase;

/** Whether the finding stops a release. */
export const isBlocking = (finding) => finding.isFixable && finding.severity === 'Critical';

const count = (n, noun) => `${n} ${noun}${n === 1 ? '' : 's'}`;

function fixCell(finding) {
  if (!finding.isFixable) return 'no version';
  return finding.fixedIn.length === 0 ? 'a newer version' : finding.fixedIn.map(code).join(', ');
}

/**
 * The job summary of one image's report.
 *
 * @param {ReturnType<typeof parseReport>} report
 * @returns {string} Markdown, ending in a newline
 */
export function renderSummary({ image, digest, findings, ignored }) {
  const reported = findings.filter(isReported);
  const blocking = findings.filter(isBlocking);
  const lines = [`## Image scan: ${code(image)}`, '', `Digest: ${code(digest)}`, ''];

  if (reported.length === 0) {
    lines.push('Nothing to report.');
  } else {
    const counts = SEVERITIES.map((severity) => [
      severity.toLowerCase(),
      reported.filter((finding) => finding.severity === severity).length,
    ]).filter(([, n]) => n > 0);
    lines.push(
      `${count(reported.length, 'finding')}: ${counts.map(([severity, n]) => `${n} ${severity}`).join(', ')}.`,
      '',
      blocking.length === 0
        ? 'None is critical with a fix, so none fails this job.'
        : `${blocking.length} critical with a fix: this job fails, and a release stops. RELEASING.md ("When the image scan stops a release") says what to do.`,
      '',
      '| Severity | Package | Installed | Fixed in | From | Finding |',
      '| --- | --- | --- | --- | --- | --- |'
    );
    for (const finding of reported) {
      const cells = [
        finding.severity.toLowerCase(),
        code(finding.packageName),
        finding.version === '' ? 'not known' : code(finding.version),
        fixCell(finding),
        `${finding.isInBase ? 'the base image' : 'this image'}${finding.path === '' ? '' : `, ${code(finding.path)}`}`,
        link(text(finding.id), finding.url),
      ];
      lines.push(`| ${cells.join(' | ')} |`);
    }
  }

  // By name, so that a rule that takes out more than it was written for shows.
  const accepted = ignored.filter(isReported);
  if (accepted.length > 0) {
    lines.push(
      '',
      `Left out by an ignore rule, of \`.grype.yaml\` or of Grype itself: ${count(accepted.length, 'finding')}.`,
      '',
      ...accepted.map(
        (finding) =>
          `- ${finding.severity.toLowerCase()}, ${code(finding.packageName)}: ${link(text(finding.id), finding.url)}`
      )
    );
  }

  const left = findings.length - reported.length;
  if (left > 0) {
    lines.push('', `Left out: ${count(left, 'finding')} of the base image that no version fixes.`);
  }
  return `${lines.join('\n')}\n`;
}

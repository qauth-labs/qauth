#!/usr/bin/env node
/**
 * image-scan report — print the job summary of one image's Grype report, and
 * fail when the image has a critical finding with a fix (#1546). The rules
 * live in `lib.mjs`; this file reads the report file and prints Markdown on
 * stdout, which image-scan.yml appends to the job summary.
 *
 * Exit codes:
 *   0  no critical finding has a fix
 *   2  the arguments are wrong, or the file cannot be read or is not a report
 *      on an image; a short note saying so is printed on stdout too, so the
 *      job summary does not stay silent
 *   3  a critical finding has a fix; not 1, which Node also exits with when a
 *      script crashes, since image-scan.yml forgives this code on a pull request
 *
 * Usage:
 *   node scripts/image-scan/report.mjs <report.json>
 */

import { readFileSync } from 'node:fs';

import { isBlocking, parseReport, renderSummary, ReportError } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_INPUT = 2;
const EXIT_BLOCKED = 3;

const USAGE = 'usage: node scripts/image-scan/report.mjs <report.json>';

function unreadable(path, reason) {
  console.error(`image-scan: ${path} ${reason}`);
  process.stdout.write(
    [
      '## Image scan',
      '',
      `The scanner's report could not be read: it ${reason}. The scan step's own log says why.`,
      '',
    ].join('\n')
  );
  return EXIT_INPUT;
}

function main(args) {
  if (args.length !== 1 || args[0].startsWith('-')) {
    console.error(`image-scan: ${USAGE}`);
    return EXIT_INPUT;
  }
  const path = args[0];

  let json;
  try {
    json = readFileSync(path, 'utf8');
  } catch (error) {
    return unreadable(path, `cannot be read (${error.code ?? error.message})`);
  }

  let report;
  try {
    report = parseReport(json);
  } catch (error) {
    if (error instanceof ReportError) return unreadable(path, error.message);
    throw error;
  }

  process.stdout.write(renderSummary(report));
  const blocking = report.findings.filter(isBlocking).length;
  if (blocking === 0) return EXIT_OK;
  // The count alone: a name from the report could carry a workflow command.
  console.error(`::error::Critical findings with a fix: ${blocking}. The job summary lists them.`);
  return EXIT_BLOCKED;
}

process.exitCode = main(process.argv.slice(2));

#!/usr/bin/env node
/**
 * dependency-audit gate — a change fails only on a high or critical advisory it
 * brings (#1552). The reading, the comparison and the rendering live in
 * `lib.mjs` and are unit-tested there; this file reads the reports and reports.
 *
 * It is given the `pnpm audit --json` report of the tree with the change and,
 * when the change touches a file the audit reads, those of the trees it is
 * compared with: its base and, for a stacked change, main. Without one the
 * change can bring no advisory, so it passes, even when its own report cannot
 * be read: the registry being down says nothing about it.
 *
 * It prints the job summary on stdout, every advisory of the change's report in
 * it, and an error annotation per advisory that fails the change on stderr.
 *
 * Exit codes:
 *   0  the change brings no high or critical advisory
 *   1  it brings one
 *   2  the arguments are wrong, or one of the compared reports cannot be read or
 *      is not an audit report (a registry error, say): no answer is not a clean
 *      audit
 *
 * Usage:
 *   node scripts/dependency-audit/gate.mjs <change.json> [<base.json>...]
 */

import { readFileSync } from 'node:fs';

import {
  broughtAdvisories,
  parseReport,
  renderChange,
  renderUnread,
  ReportError,
} from './lib.mjs';

const EXIT_OK = 0;
const EXIT_BROUGHT = 1;
const EXIT_INPUT = 2;

const USAGE =
  'usage: node scripts/dependency-audit/gate.mjs <change.json> [<base.json>...]';

/** A value from the registry as the message of a workflow command, which ends at a line break. */
const commandData = (value) =>
  value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');

function main(args) {
  if (args.length === 0 || args.some((arg) => arg.startsWith('-'))) {
    console.error(`dependency-audit: ${USAGE}`);
    return EXIT_INPUT;
  }
  const compared = args.length > 1;

  const reports = [];
  for (const path of args) {
    try {
      reports.push(parseReport(readFileSync(path, 'utf8')));
    } catch (error) {
      const reason =
        error instanceof ReportError
          ? error.message
          : `cannot be read (${error.code ?? error})`;
      console.error(
        `::${compared ? 'error' : 'warning'}::dependency-audit: ${path} ${reason}`
      );
      process.stdout.write(renderUnread(reason));
      return compared ? EXIT_INPUT : EXIT_OK;
    }
  }

  const [change, ...bases] = reports;
  const brought = compared ? broughtAdvisories(change, bases.flat()) : null;
  process.stdout.write(renderChange(change, brought));
  for (const { severity, packageName, id, title } of brought ?? []) {
    console.error(
      `::error::${commandData(`this change brings a ${severity} advisory in ${packageName}: ${id} ${title}`)}`
    );
  }
  return brought?.length ? EXIT_BROUGHT : EXIT_OK;
}

process.exitCode = main(process.argv.slice(2));

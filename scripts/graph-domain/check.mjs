#!/usr/bin/env node
/**
 * The rules of the domain graph that delurio does not check yet (#564), run by `nx run graphs:check`
 * beside delurio's own checker: a secret that leaves the server, a field whose name reads like a
 * secret's and that says nothing of it, an overlay of what the code does not have, and a policy with
 * a scope its actor does not hold (`lib.mjs`). It goes once delurio checks `sensitivity` (ADR-021
 * §6: the graph tooling is delurio's).
 *
 *   node scripts/graph-domain/check.mjs [<graphs folder>]
 *
 * Exit 0 clean, 2 a finding, 1 the check could not run.
 */
import { readdirSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { readYaml } from '@delurio/cli/yaml';

import { findingsOf, secretsOf } from './lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

/** The files `check.mjs` reads under a graphs folder, each `{ file, text }`. */
export function readGraphs(folder) {
  const read = (path) => ({
    file: relative(ROOT, path),
    text: readFileSync(path, 'utf8'),
  });
  const under = (directory, names) =>
    readdirSync(directory, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile() && names.test(entry.name))
      .map((entry) => join(entry.parentPath, entry.name))
      .sort()
      .map(read);
  return {
    domain: under(join(folder, 'domain'), /\.yaml$/).filter(
      ({ text }) => readYaml(text)?.kind === 'domain'
    ),
    graphs: under(folder, /^(?:flow|ui)\.yaml$/),
  };
}

// Resolved, so that a checkout reached through a symlink runs the check too.
if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const graphs = readGraphs(resolve(process.argv[2] ?? join(ROOT, 'graphs')));
  const found = findingsOf(graphs);
  for (const line of found) console.error(line);
  const secrets = secretsOf(graphs.domain).length;
  console.log(
    `graph-domain: ${secrets} secret fields, ${found.length} error${found.length === 1 ? '' : 's'}`
  );
  process.exitCode = found.length === 0 ? 0 : 2;
}

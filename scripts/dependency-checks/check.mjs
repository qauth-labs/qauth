#!/usr/bin/env node
/**
 * dependency-checks — every project's package.json declares what its shipped
 * source imports, and nothing more, at the workspace's own versions (#370). The rule and its exceptions live in
 * `lib.mjs` and are unit-tested there; this file asks Nx what each project
 * imports, and reports.
 *
 * It checks every project with a package.json, the workspace root's aside. The
 * imports come from Nx's project graph, through `findNpmDependencies` of
 * @nx/js: the files the project's `typecheck` target reads, less
 * `NON_SHIPPED_FILES`. A project without that target cannot be read that way,
 * so it is refused rather than skipped. The lint leg of the CI workflow runs
 * this on the whole workspace: it takes seconds, and one project's imports can
 * change what another must declare.
 *
 * It replaces `@nx/dependency-checks`, the last rule run by ESLint (#1560),
 * and finds the imports with the same function.
 *
 * Exit codes:
 *   0  every package.json is right
 *   1  a package.json is refused, one error annotation per problem
 *   2  bad arguments, or Nx cannot build the project graph
 *
 * Usage:
 *   node scripts/dependency-checks/check.mjs
 */

import { existsSync, readFileSync } from 'node:fs';
import { join, posix } from 'node:path';

import { findNpmDependencies } from '@nx/js/internal';
import { createProjectGraphAsync, workspaceRoot } from 'nx/src/devkit-exports';
import { readFileMapCache } from 'nx/src/devkit-internals';
import { API, flattenDiagnosticMessage } from 'typescript/sync';

import { EXEMPT, manifestProblems, NON_SHIPPED_FILES } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_INPUT = 2;

/** The target whose inputs are a project's sources; every project has it. */
const SOURCES_TARGET = 'typecheck';

/**
 * Whether the project's tsconfig.json turns on `importHelpers`: tsc's output
 * then imports its helpers from tslib, so tslib is a real dependency that no
 * source file names. `findNpmDependencies` looks for the setting only in a
 * `tsc --build <config>` command, which is not how Nx runs `typecheck` here.
 */
function importsHelpers(compiler, projectRoot) {
  const path = join(workspaceRoot, projectRoot, 'tsconfig.json');
  if (!existsSync(path)) return false;
  const { options, errors } = compiler.parseConfigFile(path);
  if (errors.length > 0) {
    throw new Error(
      `${path}: ${errors.map((error) => flattenDiagnosticMessage(error, '\n')).join('\n')}`
    );
  }
  return options.importHelpers === true;
}

async function main(args) {
  if (args.length > 0) {
    console.error(
      'dependency-checks: usage: node scripts/dependency-checks/check.mjs'
    );
    return EXIT_INPUT;
  }

  let graph;
  let projectFiles;
  try {
    // In this process: Nx's daemon answers before it has written the file map.
    process.env.NX_DAEMON = 'false';
    graph = await createProjectGraphAsync();
    projectFiles = readFileMapCache().fileMap.projectFileMap;
  } catch (error) {
    console.error(
      `dependency-checks: Nx cannot build the project graph: ${error.message}`
    );
    return EXIT_INPUT;
  }

  // The TypeScript compiler, a process of its own: it reads the tsconfig files.
  using compiler = new API();
  let count = 0;
  let refused = 0;
  for (const project of Object.values(graph.nodes)) {
    const { root, targets = {} } = project.data;
    const shown = posix.join(root, 'package.json');
    const path = join(workspaceRoot, shown);
    if (root === '.' || !existsSync(path)) continue;
    count += 1;

    let problems;
    if (targets[SOURCES_TARGET]) {
      const imported = findNpmDependencies(
        workspaceRoot,
        project,
        graph,
        projectFiles,
        SOURCES_TARGET,
        {
          ignoredFiles: NON_SHIPPED_FILES,
          runtimeHelpers: importsHelpers(compiler, root) ? ['tslib'] : [],
        }
      );
      problems = manifestProblems(
        JSON.parse(readFileSync(path, 'utf8')),
        Object.keys(imported),
        EXEMPT[root]
      );
    } else {
      problems = [
        `"${project.name}" has no ${SOURCES_TARGET} target, so its imports cannot be read; add a tsconfig.json`,
      ];
    }
    for (const problem of problems)
      console.error(`::error file=${shown}::${problem}`);
    if (problems.length > 0) refused += 1;
  }

  if (refused > 0) {
    console.error(
      `dependency-checks: ${refused} of ${count} package.json files refused`
    );
    return EXIT_REFUSED;
  }
  console.log(
    `dependency-checks: ${count} package.json files declare what their source imports`
  );
  return EXIT_OK;
}

process.exitCode = await main(process.argv.slice(2));

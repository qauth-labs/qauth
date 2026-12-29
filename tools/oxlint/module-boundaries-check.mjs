/**
 * The checks of `qauth/enforce-module-boundaries`, which
 * `module-boundaries.mjs` describes and loads when the rule first runs.
 *
 * What a specifier resolves to, and the graph the checks walk, come from Nx:
 * the project graph every `nx` command caches. With no cached graph the rule
 * warns and reports nothing, as Nx's did; `nx lint` always has one. That is the
 * only excuse: Nx may rename the internals used here in any release, and the
 * named imports below then fail the run instead of switching the rule off.
 */

import { dirname, join, posix, resolve } from 'node:path';

import { getRootTsConfigFileName, resolveModuleByImport } from '@nx/js';
import { TargetProjectLocator } from '@nx/js/internal';
import {
  normalizePath,
  readCachedProjectGraph,
  workspaceRoot,
} from 'nx/src/devkit-exports';
import {
  checkCircularPath,
  createProjectRootMappings,
  findFilesInCircularPath,
  findFilesWithDynamicImports,
  findProjectForPath,
  getPath,
  isRelativePath,
  pathExists,
  readFileIfExisting,
  readFileMapCache,
} from 'nx/src/devkit-internals';

const ROOT = normalizePath(workspaceRoot);

/** An import by path into another project, with or without the leading slash. */
const PATH_INTO_PROJECT = /^\/?(?:apps|libs)\//;

/** The graph Nx cached, or `undefined`: Nx throws when there is none. */
function cachedGraph() {
  try {
    return readCachedProjectGraph();
  } catch {
    return undefined;
  }
}

/** What the rule knows of the workspace, read once per Oxlint run. */
let workspace;

/** The workspace as the checks read it, or `undefined` with no cached graph. */
export function readWorkspace() {
  // The editor's language server outlives the graph it started with.
  if (workspace && !process.argv.includes('--lsp')) return workspace;
  const graph = cachedGraph();
  const files = readFileMapCache();
  if (!graph || !files) {
    process.stdout.write(
      'warning qauth/enforce-module-boundaries: Nx has no cached project graph, so module ' +
        'boundaries are not checked. Any `nx` command writes one.\n'
    );
    return undefined;
  }
  workspace = {
    graph,
    projectFiles: files.fileMap.projectFileMap,
    projectRoots: createProjectRootMappings(graph.nodes),
    locator: new TargetProjectLocator(graph.nodes, graph.externalNodes),
  };
  return workspace;
}

const quoted = (tags) => tags.map((tag) => `"${tag}"`).join(', ');

const hasTag = (project, tag) =>
  tag === '*' || (project.data.tags ?? []).includes(tag);

const isBuildable = (project) => {
  const build = project.data.targets?.build;
  return build !== undefined && build.executor !== '';
};

/** `banned` (`*` is any run of characters) as a pattern for a whole specifier. */
const bannedPattern = (banned) =>
  new RegExp(
    `^${banned
      .split(/\*+/)
      .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
      .join('.*')}$`
  );

/** The files a package's `exports` names for its subpaths, relative to the workspace root. */
function subpathEntryFiles(projectRoot) {
  const manifest = readFileIfExisting(
    join(workspaceRoot, projectRoot, 'package.json')
  );
  const files = new Set();
  const visit = (value, subpath) => {
    if (value === null || value === undefined) return;
    if (typeof value === 'string') {
      if (subpath !== '.') files.add(posix.join(projectRoot, value));
      return;
    }
    const byCondition =
      value.default || value.import || value.require || value.node;
    if (byCondition) {
      visit(byCondition, subpath);
      return;
    }
    for (const [key, nested] of Object.entries(value)) visit(nested, key);
  };
  visit(manifest ? JSON.parse(manifest).exports : undefined, '.');
  return files;
}

/** The subpath entry file of the project that `file` is, or `undefined`. */
const subpathEntry = (file, projectRoot) =>
  file !== undefined && subpathEntryFiles(projectRoot).has(file)
    ? file
    : undefined;

/** The subpath entry file that `specifier` resolves to from `sourceFile`, or `undefined`. */
const importedSubpathEntry = (specifier, sourceFile, projectRoot) =>
  subpathEntry(
    resolveModuleByImport(
      specifier,
      sourceFile,
      join(workspaceRoot, getRootTsConfigFileName())
    ),
    projectRoot
  );

/** Whether `source` reaches `target` through `import()` edges alone. */
function loadsLazily(graph, source, target, visited = new Set()) {
  if (visited.has(source)) return false;
  visited.add(source);
  return (graph.dependencies[source] ?? []).some(
    (edge) =>
      edge.type === 'dynamic' &&
      (edge.target === target ||
        loadsLazily(graph, edge.target, target, visited))
  );
}

/** The path from `target` to each project it reaches (itself included) that has one of `tags`. */
const pathsToTags = (graph, target, tags) =>
  Object.keys(graph.nodes)
    .filter(
      (name) =>
        tags.some((tag) => hasTag(graph.nodes[name], tag)) &&
        pathExists(graph, target.name, name)
    )
    .map((name) =>
      name === target.name ? [target] : getPath(graph, target.name, name)
    );

/**
 * What is wrong with one import: `{ messageId, data }`, or `undefined`.
 *
 * @param {object} known what `readWorkspace` returned
 * @param {object} options the rule's options
 * @param {object} imported
 * @param {string} imported.sourceFile the importing file, relative to the workspace root
 * @param {string} imported.specifier the module it imports
 * @param {boolean} imported.isStatic whether an `import` declaration that is
 *   not `import type` imports it
 */
export function importProblem(
  known,
  options,
  { sourceFile, specifier, isStatic }
) {
  const { graph, projectFiles, projectRoots, locator } = known;
  const { depConstraints = [], enforceBuildableLibDependency = false } =
    options;
  const projectOf = (file) =>
    graph.nodes[findProjectForPath(file, projectRoots)];

  const source = projectOf(sourceFile);
  if (!source) return undefined;

  const isPathIntoProject = PATH_INTO_PROJECT.test(specifier);
  let target;
  if (isPathIntoProject) {
    target = projectOf(specifier);
  } else if (/^\.\.?\//.test(specifier)) {
    const file = normalizePath(resolve(ROOT, dirname(sourceFile), specifier));
    target = projectOf(file.slice(ROOT.length + 1));
  }
  if (isPathIntoProject || (target && target !== source)) {
    return { messageId: 'noRelativeOrAbsoluteImportsAcrossLibraries' };
  }

  if (!target) {
    const name = locator.findProjectFromImport(specifier, sourceFile);
    target = graph.nodes[name] ?? graph.externalNodes?.[name];
  }
  if (!target) {
    return isRelativePath(specifier) || specifier.startsWith('/')
      ? { messageId: 'noRelativeOrAbsoluteExternals' }
      : undefined;
  }

  if (target === source) {
    const { root } = source.data;
    return isRelativePath(specifier) ||
      importedSubpathEntry(specifier, sourceFile, root) !==
        subpathEntry(sourceFile, root)
      ? undefined
      : { messageId: 'noSelfCircularDependencies', data: { imp: specifier } };
  }

  const constraints = depConstraints.filter(({ sourceTag }) =>
    hasTag(source, sourceTag)
  );

  if (target.type === 'npm') {
    const { packageName } = target.data;
    const isPackage =
      specifier === packageName || specifier.startsWith(`${packageName}/`);
    const banning = constraints.find(({ bannedExternalImports = [] }) =>
      bannedExternalImports.some((banned) =>
        bannedPattern(banned).test(specifier)
      )
    );
    return isPackage && banning
      ? {
          messageId: 'bannedExternalImportsViolation',
          data: { sourceTag: banning.sourceTag, imp: specifier },
        }
      : undefined;
  }

  const cycle = checkCircularPath(graph, source, target);
  if (cycle.length > 0) {
    const files = findFilesInCircularPath(projectFiles, cycle).map((chain) =>
      chain.length > 1
        ? `[${chain.map((file) => `\n    ${file}`).join(',')}\n  ]`
        : chain[0]
    );
    return {
      messageId: 'noCircularDependencies',
      data: {
        sourceProjectName: source.name,
        targetProjectName: target.name,
        path: [source.name, ...cycle.map(({ name }) => name)].join(' -> '),
        filePaths: [sourceFile, ...files]
          .map((entry) => `- ${entry}`)
          .join('\n'),
      },
    };
  }

  if (target.type === 'app') return { messageId: 'noImportsOfApps' };
  if (target.type === 'e2e') return { messageId: 'noImportsOfE2e' };

  if (
    enforceBuildableLibDependency &&
    source.type === 'lib' &&
    isBuildable(source) &&
    !isBuildable(target)
  ) {
    return { messageId: 'noImportOfNonBuildableLibraries' };
  }

  if (
    isStatic &&
    loadsLazily(graph, source.name, target.name) &&
    !importedSubpathEntry(specifier, sourceFile, target.data.root)
  ) {
    const files = findFilesWithDynamicImports(
      projectFiles,
      source.name,
      target.name
    );
    return {
      messageId: 'noImportsOfLazyLoadedLibraries',
      data: {
        targetProjectName: target.name,
        filePaths: files.map(({ file }) => `- ${file}`).join('\n'),
      },
    };
  }

  if (depConstraints.length > 0 && constraints.length === 0) {
    return { messageId: 'projectWithoutTagsCannotHaveDependencies' };
  }
  for (const constraint of constraints) {
    const {
      sourceTag,
      onlyDependOnLibsWithTags: only,
      notDependOnLibsWithTags: not,
    } = constraint;
    if (only?.length > 0 && !only.some((tag) => hasTag(target, tag))) {
      return {
        messageId: 'onlyTagsConstraintViolation',
        data: { sourceTag, tags: quoted(only) },
      };
    }
    if (only?.length === 0 && (target.data.tags ?? []).length > 0) {
      return {
        messageId: 'emptyOnlyTagsConstraintViolation',
        data: { sourceTag },
      };
    }
    const paths = not?.length > 0 ? pathsToTags(graph, target, not) : [];
    if (paths.length > 0) {
      return {
        messageId: 'notTagsConstraintViolation',
        data: {
          sourceTag,
          tags: quoted(not),
          projects: paths
            .map((path) => `- ${path.map(({ name }) => name).join(' -> ')}`)
            .join('\n'),
        },
      };
    }
  }
  return undefined;
}

/** `filename` relative to the workspace root, as the project graph names files. */
export const workspacePath = (filename) =>
  normalizePath(filename).slice(ROOT.length + 1);

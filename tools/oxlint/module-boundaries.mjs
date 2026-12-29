/**
 * `qauth/enforce-module-boundaries`: which workspace project may import which.
 *
 * It replaces Nx's `@nx/enforce-module-boundaries`, which ran inside Oxlint
 * but loads ESLint as a library (`@nx/eslint-plugin` through
 * `@typescript-eslint/utils`), so it kept ESLint installed (#1560). The
 * checks, their order, their messages and the option names are Nx's, for the
 * options `.oxlintrc.json` sets; the schema below refuses every other one, so
 * an option this rule does not implement cannot be set and ignored. Left out
 * with those options: autofixes, tags written as globs or regular
 * expressions, and the module federation and Angular cases.
 *
 * For each import the first check that fails is reported:
 *
 * 1. another project is imported by its package name, never by a path;
 * 2. a project imports its own files by a relative path, unless the import
 *    names another entry point (`exports` subpath) of the package;
 * 3. an npm package is not one `bannedExternalImports` names;
 * 4. the import closes no cycle between projects;
 * 5. the target is neither an application nor an e2e project;
 * 6. a buildable library imports buildable libraries only;
 * 7. a library loaded with `import()` is not also imported statically;
 * 8. the tags satisfy every `depConstraints` entry of the source project.
 *
 * The checks are in `module-boundaries-check.mjs`, which reads Nx. It is loaded
 * when the rule first runs, not with this file: loading Nx takes four times as
 * long as the rest of Oxlint's start, and every run loads this plugin, also the
 * lint guards' tests, which start Oxlint once per sample and never turn this
 * rule on.
 */

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

/** A tag, or `*` for every project. A glob or a regular expression is refused. */
const TAG = { type: 'string', pattern: '^(?:\\*|[^*/]+)$' };
const TAGS = { type: 'array', items: TAG };

/** The string literal a `require(...)` or `require.resolve(...)` call names, or `undefined`. */
function requiredSpecifier({ callee, arguments: [argument] }) {
  const isRequire = callee.type === 'Identifier' && callee.name === 'require';
  const isResolve =
    callee.type === 'MemberExpression' &&
    callee.object.type === 'Identifier' &&
    callee.object.name === 'require' &&
    callee.property.type === 'Identifier' &&
    callee.property.name === 'resolve';
  return isRequire || isResolve ? literalString(argument) : undefined;
}

const literalString = (node) =>
  node?.type === 'Literal' && typeof node.value === 'string'
    ? node.value
    : undefined;

export const enforceModuleBoundaries = {
  meta: {
    type: 'suggestion',
    docs: {
      description:
        'Allow only the imports between projects that their tags permit',
    },
    schema: [
      {
        type: 'object',
        properties: {
          enforceBuildableLibDependency: { type: 'boolean' },
          depConstraints: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                sourceTag: TAG,
                onlyDependOnLibsWithTags: TAGS,
                notDependOnLibsWithTags: TAGS,
                bannedExternalImports: {
                  type: 'array',
                  items: { type: 'string' },
                },
              },
              required: ['sourceTag'],
              additionalProperties: false,
            },
          },
        },
        additionalProperties: false,
      },
    ],
    messages: {
      noRelativeOrAbsoluteImportsAcrossLibraries:
        'Projects cannot be imported by a relative or absolute path, and must begin with a npm scope',
      noRelativeOrAbsoluteExternals:
        'External resources cannot be imported using a relative or absolute path',
      noSelfCircularDependencies:
        'Projects should use relative imports to import from other files within the same project. Use "./path/to/file" instead of import from "{{imp}}"',
      bannedExternalImportsViolation:
        'A project tagged with "{{sourceTag}}" is not allowed to import "{{imp}}"',
      noCircularDependencies:
        'Circular dependency between "{{sourceProjectName}}" and "{{targetProjectName}}" detected: {{path}}\n\nCircular file chain:\n{{filePaths}}',
      noImportsOfApps: 'Imports of apps are forbidden',
      noImportsOfE2e: 'Imports of e2e projects are forbidden',
      noImportOfNonBuildableLibraries:
        'Buildable libraries cannot import or export from non-buildable libraries',
      noImportsOfLazyLoadedLibraries:
        'Static imports of lazy-loaded libraries are forbidden.\n\nLibrary "{{targetProjectName}}" is lazy-loaded in these files:\n{{filePaths}}',
      projectWithoutTagsCannotHaveDependencies:
        'A project without tags matching at least one constraint cannot depend on any libraries',
      onlyTagsConstraintViolation:
        'A project tagged with "{{sourceTag}}" can only depend on libs tagged with {{tags}}',
      emptyOnlyTagsConstraintViolation:
        'A project tagged with "{{sourceTag}}" cannot depend on any libs with tags',
      notTagsConstraintViolation:
        'A project tagged with "{{sourceTag}}" can not depend on libs tagged with {{tags}}\n\nViolation detected in:\n{{projects}}',
    },
  },
  create(context) {
    const {
      importProblem,
      readWorkspace,
      workspacePath,
    } = require('./module-boundaries-check.mjs');
    const known = readWorkspace();
    if (!known) return {};
    const options = context.options[0] ?? {};
    const sourceFile = workspacePath(context.filename);

    const check = (node, specifier, isStatic = false) => {
      if (specifier === undefined) return;
      const problem = importProblem(known, options, {
        sourceFile,
        specifier,
        isStatic,
      });
      if (problem) context.report({ node, ...problem });
    };

    return {
      ImportDeclaration: (node) =>
        check(node, literalString(node.source), node.importKind !== 'type'),
      ImportExpression: (node) => check(node, literalString(node.source)),
      ExportAllDeclaration: (node) => check(node, literalString(node.source)),
      ExportNamedDeclaration: (node) => check(node, literalString(node.source)),
      CallExpression: (node) => check(node, requiredSpecifier(node)),
    };
  },
};
